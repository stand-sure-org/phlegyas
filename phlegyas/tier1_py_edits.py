"""Tier 1: an environment's name in the prose of a Python text edit.

Agents often edit files with ``python3 - <<'EOF'``. When the text being written
mentions "production", the environment-name rules used to deny the command, though
the same text through the Edit tool passes. ``strip_python_edits`` drops the body
of such a script for those rules only, and only if the script can do nothing but
read and write files:

- The heredoc is quoted, read by a bare ``python``/``python3``, and really is a
  heredoc (not text inside a quote, a comment or another heredoc).
- Nothing reads the script's output: no pipe, redirect or group around it.
- It imports only the modules in ``_MODULES``, uses only the listed names from
  them and ordinary text and file methods, and never names ``eval``, ``getattr``
  or the like.
- The name appears only in prose: comments, or strings with spaces in them, and
  not as part of a path.
- The rest of the command doesn't use a file the script mentions. If it runs a
  script or build tool, the edit may only touch Markdown.

Anything else keeps its body, so the rules see it.
"""

from __future__ import annotations

import ast
import io
import re
import tokenize
import warnings

from phlegyas.shell_text import _EXECUTOR_RE
from phlegyas.tier1_selfmod import _extract_heredocs, _tokens, _Unparseable

_PY_EDIT_RE = re.compile(
    r"(?P<open>(?:^|(?<=[;&\n]))[ \t]*python3?(?:[ \t]+-[IBEsSu]+)*[ \t]+-(?P<args>(?:[ \t]+[\w./~-]+)*)"
    r"[ \t]*<<[ \t]*(?P<q>['\"])(?P<tag>\w+)(?P=q)[ \t]*(?P<tail>(?:;|&&)[^\n]*)?\n)"
    r"(?P<body>.*?)(?P<close>^(?P=tag)$)",
    re.DOTALL | re.MULTILINE,
)
_MAX_BODY = 200_000

# What a text edit may use from each module. Attributes matter: pathlib.os is os.
_MODULES = {
    "json": frozenset({"dump", "dumps", "load", "loads"}),
    "pathlib": frozenset({"Path", "PurePath"}),
    "re": frozenset(
        {
            "A", "ASCII", "DOTALL", "I", "IGNORECASE", "M", "MULTILINE", "S", "VERBOSE", "X",
            "compile", "escape", "findall", "finditer", "fullmatch", "match", "search", "split",
            "sub", "subn",
        }
    ),
    "sys": frozenset({"argv", "exit", "stderr", "stdout"}),
    "textwrap": frozenset({"dedent", "fill", "indent", "wrap"}),
}  # fmt: skip
# What it may use from anything else: methods of str, list, dict, set, files, paths
# and matches. An allow-list, since Path(...).parser is the posixpath module.
_ATTRIBUTES = frozenset(
    {
        "add", "append", "capitalize", "casefold", "center", "clear", "close", "copy", "count",
        "difference", "discard", "end", "endswith", "exists", "expanduser", "extend", "find",
        "flush", "format", "get", "glob", "group", "groups", "index", "insert", "intersection",
        "is_dir", "is_file", "isalnum", "isalpha", "isdigit", "isspace", "items", "iterdir",
        "join", "joinpath", "keys", "ljust", "lower", "lstrip", "mkdir", "name", "open", "parent",
        "partition", "pop", "read", "read_text", "readline", "readlines", "relative_to",
        "removeprefix", "removesuffix", "replace", "resolve", "reverse", "rfind", "rglob",
        "rindex", "rjust", "rpartition", "rsplit", "rstrip", "seek", "setdefault", "sort", "span",
        "split", "splitlines", "start", "startswith", "stem", "strip", "sub", "subn", "suffix",
        "tell", "title", "translate", "truncate", "union", "update", "upper", "values", "write",
        "write_text", "writelines", "zfill", "findall", "finditer", "fullmatch", "match", "search",
    }
)  # fmt: skip
_FORBIDDEN_NAMES = frozenset(
    {
        "breakpoint", "compile", "delattr", "eval", "exec", "getattr", "globals", "help", "input",
        "locals", "setattr", "vars",
    }
)  # fmt: skip

_ENV_NAME_RE = re.compile(r"production|prod[-_]|--env=prod", re.IGNORECASE)
# Programs that run the text they are given, by name or path.
_RUNS_TEXT_RE = re.compile(
    r"(?<![\w.-])(?:sh|bash|zsh|dash|ksh|fish|eval|source|exec|ssh|xargs|parallel)(?![\w.-])"
    r"|(?:^|[;&|\s])\.\s",
    re.MULTILINE,
)
# Settings before the script that change what `python3` runs.
_PYTHON_SETTING_RE = re.compile(r"(?<!\w)(?:PATH|PYTHON\w*|alias\s.*)=")
# Shell syntax before the script that could collect its output.
_GROUP_RE = re.compile(r"[(){}`#]|(?<![\w./-])(?:do|then|else|if|while|until)(?![\w./-])")
_PATH_LIKE_RE = re.compile(r"^[^\s]*(?:/[^\s]*|\.\w{1,10})$")
_BUILD_FILES = frozenset({"makefile", "gnumakefile", "justfile", "dockerfile", "rakefile"})


def _only_edits_text(tree: ast.AST) -> bool:
    """True if the script has no way to anything but its own code, files and text."""
    modules: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name not in _MODULES:
                    return False
                modules[alias.asname or alias.name] = alias.name
        elif isinstance(node, ast.ImportFrom):
            allowed = _MODULES.get(node.module or "", frozenset())
            if node.level or any(alias.name not in allowed for alias in node.names):
                return False
    module_uses = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Match):  # `case Path(parser=q)` reads an attribute
            return False
        if isinstance(node, ast.Attribute):
            allowed = _ATTRIBUTES
            if isinstance(node.value, ast.Name) and node.value.id in modules:
                allowed = _MODULES[modules[node.value.id]]
                module_uses.add(id(node.value))
            if node.attr not in allowed:
                return False
    for node in ast.walk(tree):
        if isinstance(node, ast.Name):
            if node.id in _FORBIDDEN_NAMES or node.id.startswith("__"):
                return False
            # A module passed around or renamed could be asked for anything.
            if node.id in modules and id(node) not in module_uses:
                return False
    return True


def _is_prose(text: str) -> bool:
    """An environment's name in ``text`` is a word in a sentence, not a path or value."""
    if not re.search(r"\s", text.strip()):
        return False
    # In a longer text a path may be mentioned in a sentence, but not stand alone.
    lines = text.strip().split("\n")
    words = (
        text.split() if len(lines) == 1 else [ln.strip() for ln in lines if " " not in ln.strip()]
    )
    return not any(_ENV_NAME_RE.search(w) and re.search(r"[/~\\]", w) for w in words)


def _names_only_in_prose(body: str, tree: ast.AST) -> bool:
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant):
            value = node.value
            if isinstance(value, bytes) and _ENV_NAME_RE.search(value.decode("latin-1")):
                return False
            if isinstance(value, str) and _ENV_NAME_RE.search(value) and not _is_prose(value):
                return False
    names = tokenize.generate_tokens(io.StringIO(body).readline)
    return not any(t.type == tokenize.NAME and _ENV_NAME_RE.search(t.string) for t in names)


def _is_text_edit(match: re.Match[str], command: str) -> bool:
    body, args = match.group("body"), match.group("args").split()
    before = command[: match.start()]
    rest = f"{before}\n{match.group('tail') or ''}\n{command[match.end() :]}"
    if len(body) > _MAX_BODY or before.endswith("\\\n") or _RUNS_TEXT_RE.search(rest):
        return False
    # The heredocs before this one are closed, and so are the quotes.
    outside, _ = _extract_heredocs(before)
    _tokens(outside)
    if _GROUP_RE.search(outside) or _PYTHON_SETTING_RE.search(outside):
        return False

    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        tree = ast.parse(body)
    if not _only_edits_text(tree) or not _names_only_in_prose(body, tree):
        return False

    texts = [
        n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str)
    ]
    files = args + [t for t in texts if _PATH_LIKE_RE.match(t) or t.lower() in _BUILD_FILES]
    if any(name and name in rest for name in (f.rstrip("/").rsplit("/", 1)[-1] for f in files)):
        return False
    if _EXECUTOR_RE.search(rest):
        return bool(files) and all(f.endswith(".md") for f in files)
    return True


def strip_python_edits(command: str) -> str:
    """Drop the bodies of Python scripts that only edit text, for the name rules."""

    def blank(m: re.Match[str]) -> str:
        try:
            inert = _is_text_edit(m, command)
        except (_Unparseable, SyntaxError, ValueError, RecursionError, MemoryError):
            inert = False
        except tokenize.TokenError:
            inert = False
        return m.group("open") + m.group("close") if inert else m.group(0)

    return _PY_EDIT_RE.sub(blank, command)
