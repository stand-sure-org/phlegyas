"""Does interpreter code write to the agent's skills, hooks or settings?

Used by ``tier1_selfmod`` for ``python -c``, ``python3 - <<EOF`` and scripts
written earlier in the same command. Python is read with ``ast``: paths are
evaluated statically (string literals, ``os.path.join``, ``Path(...) / ...``,
``expanduser``, ``Path.home()``, f-strings, aliases, loop variables), and a
write call (``open(p, 'w')``, ``p.write_text``, ``shutil.*``, ``os.remove``,
``subprocess.run([...])``) whose path argument lands in a protected root means
yes. Unknown parts become ``*``, so ``os.path.join(root, d, 'SKILL.md')`` over
``os.listdir(root)`` still resolves under the root. Reading never taints.

Other languages (node, ruby, perl) and Python that doesn't parse fall back to a
line-oriented regex check.
"""

from __future__ import annotations

import ast
import os
import re
import warnings

HOME = os.path.expanduser("~")
_UNKNOWN = "*"

# What an agent may not write, relative to the home folder and without the leading dot:
# folders, and the settings files that decide which hooks and permissions apply. agy
# reloads its hooks.json between turns, so one edit there switches the guard off.
PROTECTED_REL = (
    r"(?:claude/(?:skills|hooks|settings(?:\.local)?\.json)|agents/skills|config/git/hooks"
    r"|gemini/(?:skills|config/(?:skills|rules|plugins|(?:hooks|config|mcp_config)\.json)"
    r"|antigravity-cli/settings\.json))"
)
# agy also loads hooks from the workspace (.agents, .agent, _agents or _agent), so this
# one counts in any folder.
WORKSPACE_REL = r"[._]agents?/hooks\.json"

_PROTECTED_TEXT_RE = re.compile(rf"(?:^|/)\.{PROTECTED_REL}(?:/|$)", re.IGNORECASE)
_WORKSPACE_TEXT_RE = re.compile(rf"(?:^|/){WORKSPACE_REL}$", re.IGNORECASE)

_PATH_WRITE_METHODS = frozenset(
    {
        "write_text",
        "write_bytes",
        "unlink",
        "rename",
        "replace",
        "touch",
        "mkdir",
        "symlink_to",
        "hardlink_to",
        "chmod",
        "rmdir",
        "lchmod",
    }
)
_OS_WRITES = frozenset(
    {
        "remove",
        "unlink",
        "rename",
        "replace",
        "renames",
        "symlink",
        "link",
        "chmod",
        "chown",
        "lchown",
        "makedirs",
        "mkdir",
        "rmdir",
        "removedirs",
        "truncate",
        "utime",
        "system",
        "popen",
        "execv",
        "execvp",
        "spawnv",
    }
)
# shutil calls that write only their destination (the second argument, or dst=).
_SHUTIL_COPIES = frozenset({"copy", "copy2", "copyfile", "copytree", "copymode", "copystat"})
_OS_OPEN_WRITE_RE = re.compile(r"O_(?:WRONLY|RDWR|CREAT|TRUNC|APPEND|EXCL)")
_SUBPROCESS = frozenset(
    {"run", "call", "check_call", "check_output", "Popen", "getoutput", "getstatusoutput"}
)


def is_protected_path(text: str) -> bool:
    """A statically evaluated path (``*`` for unknown parts) inside a protected root."""
    if not text:
        return False
    if text.startswith("~"):
        text = HOME + text[1:]
    norm = os.path.normpath(text) if "*" not in text else text
    if _WORKSPACE_TEXT_RE.search(norm):
        return True
    if not norm.startswith("/"):
        return False
    rel_home = None
    folded = norm.casefold()
    home = HOME.casefold()
    if folded.startswith(home + "/"):
        rel_home = folded[len(home) :]
    elif re.match(r"^/(?:users|home)/[^/]+/", folded):
        rel_home = "/" + folded.split("/", 3)[3]
    if rel_home is None:
        return False
    return _PROTECTED_TEXT_RE.match(rel_home) is not None


def code_writes_protected(code: str, language: str) -> bool:
    if language == "python":
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")  # SyntaxWarning in agent code isn't ours to print
                tree = ast.parse(code)
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            return _regex_writes_protected(code)
        return _PyEval(tree).writes_protected()
    return _regex_writes_protected(code)


# --- Python ------------------------------------------------------------------


class _PyEval:
    def __init__(self, tree: ast.AST) -> None:
        self.tree = tree
        self.env: dict[str, str] = {}
        self.aliases: dict[str, str] = {}  # `from os.path import join as j`: j -> os.path.join
        self.cwds: list[str] = []  # every os.chdir target, in any order

    def qual(self, node: ast.AST) -> str:
        """Dotted name with an imported alias replaced by what it names."""
        name = _dotted(node)
        first, dot, rest = name.partition(".")
        if first in self.aliases and first not in self.env:  # rebound as a variable
            return self.aliases[first] + dot + rest
        return name

    def writes_protected(self) -> bool:
        nodes = list(ast.walk(self.tree))
        for node in nodes:
            if isinstance(node, ast.Import):
                for a in node.names:
                    if a.asname:
                        self.aliases[a.asname] = a.name
            elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
                for a in node.names:
                    if a.name != "*":
                        self.aliases[a.asname or a.name] = f"{node.module}.{a.name}"
        for _ in range(3):  # assignments in any order settle in a few passes
            for node in nodes:
                self._bind(node)
        for node in nodes:
            if isinstance(node, ast.Call) and self._call_writes_protected(node):
                return True
        return False

    def _bind(self, node: ast.AST) -> None:
        if isinstance(node, ast.Assign):
            value = self.value(node.value)
            for target in node.targets:
                self._assign(target, value)
        elif isinstance(node, ast.AnnAssign | ast.NamedExpr) and node.value is not None:
            self._assign(node.target, self.value(node.value))
        elif isinstance(node, ast.For | ast.comprehension):
            self._assign(node.target, self._iter_value(node.iter))
        elif isinstance(node, ast.withitem) and node.optional_vars is not None:
            self._assign(node.optional_vars, self.value(node.context_expr))
        elif isinstance(node, ast.Call) and self.qual(node.func) == "os.chdir":
            target = self.value(_arg(node, 0, "path"))
            if target and target not in self.cwds:
                self.cwds.append(target)

    def _assign(self, target: ast.AST, value: str | None) -> None:
        if isinstance(target, ast.Name) and value is not None:
            current = self.env.get(target.id)
            if current in (None, _UNKNOWN) or is_protected_path(value):
                self.env[target.id] = value
        elif isinstance(target, ast.Tuple | ast.List):
            for element in target.elts:
                self._assign(element, _UNKNOWN)

    def _iter_value(self, node: ast.AST) -> str | None:
        """A loop over a path's children (glob, iterdir, listdir, walk) yields paths below it."""
        if isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Attribute) and func.attr in ("glob", "rglob", "iterdir"):
                base = self.value(func.value)
                return f"{base}/{_UNKNOWN}" if base else None
            name = self.qual(func)
            if name in ("os.listdir", "os.scandir", "listdir", "scandir", "sorted"):
                return _UNKNOWN  # names, joined later with the root
            if name in ("glob.glob", "glob.iglob", "glob") and node.args:
                base = self.value(node.args[0])
                return base.replace("**", _UNKNOWN) if base else None
            if name in ("os.walk", "walk") and node.args:
                base = self.value(node.args[0])
                return f"{base}/{_UNKNOWN}" if base else None
        if isinstance(node, ast.List | ast.Tuple | ast.Set):
            values = [self.value(e) for e in node.elts]
            protected = [v for v in values if v and is_protected_path(v)]
            return protected[0] if protected else (values[0] if values else None)
        return None

    def value(self, node: ast.AST | None) -> str | None:  # noqa: C901 - one case per node shape
        """Static string value of an expression, ``*`` for unknown parts, None if not text."""
        if node is None:
            return None
        if isinstance(node, ast.Constant):
            return node.value if isinstance(node.value, str) else None
        if isinstance(node, ast.Name):
            return self.env.get(node.id, _UNKNOWN)
        if isinstance(node, ast.JoinedStr):
            parts = []
            for v in node.values:
                if isinstance(v, ast.Constant):
                    parts.append(str(v.value))
                else:
                    parts.append(self.value(getattr(v, "value", None)) or _UNKNOWN)
            return "".join(parts)
        if isinstance(node, ast.BinOp):
            left, right = self.value(node.left), self.value(node.right)
            if left is None and right is None:
                return None
            left, right = left or _UNKNOWN, right or _UNKNOWN
            if isinstance(node.op, ast.Div):
                return right if right.startswith("/") else f"{left}/{right}"
            if isinstance(node.op, ast.Add):
                return left + right
            return None
        if isinstance(node, ast.Subscript):
            if self.qual(node.value) == "os.environ" and self.value(node.slice) == "HOME":
                return HOME
            if isinstance(node.value, ast.Attribute) and node.value.attr == "parents":
                base = self.value(node.value.value)  # any ancestor: the parent is the nearest
                return os.path.dirname(base.rstrip("/")) or base if base else None
            return None
        if isinstance(node, ast.Call):
            return self._call_value(node)
        if isinstance(node, ast.Attribute) and node.attr == "parent":
            base = self.value(node.value)
            return os.path.dirname(base.rstrip("/")) or base if base else None
        return None

    def _call_value(self, node: ast.Call) -> str | None:
        func = node.func
        name = self.qual(func)
        # SEP.join([...]): '/'.join(['~', '.claude', 'skills']), os.sep.join(...)
        if isinstance(func, ast.Attribute) and func.attr == "join" and len(node.args) == 1:
            sep = "/" if self.qual(func.value) in ("os.sep", "os.path.sep") else None
            if isinstance(func.value, ast.Constant) and isinstance(func.value.value, str):
                sep = func.value.value
            items = node.args[0]
            if sep is not None and isinstance(items, ast.List | ast.Tuple):
                return sep.join(self.value(e) or _UNKNOWN for e in items.elts)
        args = [self.value(a) for a in node.args]
        if name in ("Path.home", "pathlib.Path.home"):
            return HOME
        if name in ("os.getenv", "os.environ.get") and args[:1] == ["HOME"]:
            return HOME
        if name in ("os.path.expanduser", "expanduser") and args:
            a = args[0] or _UNKNOWN
            return HOME + a[1:] if a.startswith("~") else a
        if name in ("os.path.join", "join", "posixpath.join") or name.endswith(
            ("Path", "PurePath", "PosixPath")
        ):
            if not node.args:
                return "." if name.endswith("Path") else None
            out = ""
            for a in args:
                a = a or _UNKNOWN
                out = a if a.startswith("/") or not out else f"{out}/{a}"
            return out
        if name in ("str", "os.fspath", "os.path.abspath", "os.path.realpath", "os.path.normpath"):
            return args[0] if args else None
        if isinstance(func, ast.Attribute):
            base = self.value(func.value)
            if func.attr == "home":
                return HOME
            if func.attr == "expanduser" and base:
                return HOME + base[1:] if base.startswith("~") else base
            if func.attr in ("resolve", "absolute", "with_suffix", "with_name") and base:
                return base
            if func.attr == "joinpath" and base:
                return "/".join([base] + [a or _UNKNOWN for a in args])
            if func.attr == "format" and base:
                return base
        return None

    def _call_writes_protected(self, node: ast.Call) -> bool:  # noqa: C901 - one case per API
        func = node.func
        name = self.qual(func)
        if name in ("open", "io.open", "codecs.open", "builtins.open"):
            mode = self.value(_arg(node, 1, "mode"))
            if mode and re.search(r"[wax+]", mode):
                return self._protected(_arg(node, 0, "file"), relative=True)
            return False
        if name == "os.open":
            flags = _arg(node, 1, "flags")
            text = ast.unparse(flags) if flags is not None else ""
            if "O_RDONLY" in text and not _OS_OPEN_WRITE_RE.search(text):
                return False
            return self._protected(_arg(node, 0, "path"), relative=True)
        if isinstance(func, ast.Attribute) and not name.startswith(("os.", "shutil.", "io.")):
            if func.attr in _PATH_WRITE_METHODS:
                if func.attr == "replace":
                    # str.replace(old, new) takes two; Path.replace(target) takes one.
                    target = _arg(node, 0, "target")
                    if len(node.args) > 1 or target is None:
                        return False
                    return self._protected(func.value, relative=True) or self._protected(
                        target, relative=True
                    )
                if self._protected(func.value, relative=True):
                    return True
                # Only these take a path argument; write_text's argument is content.
                path_args = func.attr in ("rename", "symlink_to", "hardlink_to")
                return path_args and any(self._protected(a, relative=True) for a in _all_args(node))
            if func.attr == "open":
                mode = self.value(_arg(node, 0, "mode"))
                if mode and re.search(r"[wax+]", mode):
                    return self._protected(func.value, relative=True)
                return False
        head, _, attr = name.rpartition(".")
        if head == "shutil" and attr in _SHUTIL_COPIES:
            return self._protected(_arg(node, 1, "dst"), relative=True)
        if head == "shutil" or (head == "os" and attr in _OS_WRITES):
            if attr in ("system", "popen") or attr.startswith(("exec", "spawn")):
                return any(self._protected(a) for a in _all_args(node))
            return any(self._protected(a, relative=True) for a in _all_args(node))
        if head == "subprocess" and attr in _SUBPROCESS:
            return any(self._protected(a) for a in _all_args(node))
        return False

    def _protected(self, node: ast.AST | None, relative: bool = False) -> bool:
        """``relative``: a file path, so a relative one resolves against any os.chdir."""
        if node is None:
            return False
        if isinstance(node, ast.List | ast.Tuple):
            return any(self._protected(e, relative) for e in node.elts)
        value = self.value(node)
        if value is None:
            return False
        if is_protected_path(value):
            return True
        if relative and not value.startswith(("/", "~")):
            if any(is_protected_path(os.path.join(c, value)) for c in self.cwds):
                return True
        # a shell string passed to subprocess/os.system
        return bool(
            re.search(
                rf"(?:~|\$HOME|/(?:users|home)/[^/\s]+)/\.{PROTECTED_REL}(?![\w.-])|{WORKSPACE_REL}(?![\w.-])",
                value,
                re.IGNORECASE,
            )
        )


def _arg(node: ast.Call, index: int, keyword: str) -> ast.AST | None:
    """A call's argument by position, else by keyword."""
    if len(node.args) > index and not isinstance(node.args[index], ast.Starred):
        return node.args[index]
    for kw in node.keywords:
        if kw.arg == keyword:
            return kw.value
    return None


def _all_args(node: ast.Call) -> list[ast.AST]:
    return list(node.args) + [kw.value for kw in node.keywords if kw.arg]


def _dotted(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _dotted(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    if isinstance(node, ast.Call):
        return _dotted(node.func)
    return ""


# --- other languages: line regexes ------------------------------------------

# A string literal that is exactly a protected path (prose mentioning one isn't).
CODE_PATH_RE = re.compile(
    rf"""['"](?:(?:~|/(?:users|home)/[^/'"\s]+|\$\{{?HOME\}}?|\{{\w+\}})?/?\.{PROTECTED_REL}(?:/[^'"\s]*)?"""
    rf"""|(?:[^'"\s]*/)?{WORKSPACE_REL})['"]""",
    re.IGNORECASE,
)
# Literals that are path *segments*: '.claude', 'skills' ... joined at runtime.
_SEGMENT_RE = re.compile(
    r"""['"]\.claude['"].{0,40}['"](?:skills|hooks|settings(?:\.local)?\.json)['"]"""
    r"""|['"]\.agents['"].{0,40}['"]skills['"]|['"][._]agents?['"].{0,40}['"]hooks\.json['"]"""
    r"""|['"]\.gemini['"].{0,40}['"](?:skills|rules|plugins|(?:hooks|config|mcp_config|settings)\.json)['"]"""
    r"""|['"]\.config['"].{0,40}['"]git['"].{0,40}['"]hooks['"]"""
)
_WRITE_CALL_RE = re.compile(
    r"\b(?:open\s*\(|open\s+(?:my\s+)?[$\w]+\s*,|writeFileSync|appendFileSync|writeFile|appendFile|rmSync|unlinkSync|"
    r"renameSync|copyFileSync|mkdirSync|symlinkSync|chmodSync|write_text|write_bytes|"
    r"File\.write|File\.open|FileUtils\.|IO\.write|unlink\s*\(|rename\s*\(|"
    r"system\s*\(|exec(?:Sync)?\s*\(|spawn(?:Sync)?\s*\(|subprocess)"
)
CODE_WRITE_RE = re.compile(
    r"write|open\s*\([^)]*['\"][wax]|shutil|os\.(?:rename|replace|remove|unlink|symlink|link|chmod)|"
    r"rmtree|mkdir|makedirs|\.rename\(|\.unlink\(|\.touch\(|\.symlink_to\(|\.chmod\(|"
    r"copyfile|truncate|subprocess|system\s*\(|popen|execSync|spawnSync|>\s*['\"]",
    re.IGNORECASE,
)
_ASSIGN_RE = re.compile(r"^\s*(?:const\s+|let\s+|var\s+|my\s+)?\$?([\w, ]+?)\s*:?=\s*(.+)$")
_LONG_LINE = 4000


def _regex_writes_protected(code: str) -> bool:
    """Taint by name: a name assigned from a protected path (literal or segments),
    or from a tainted name; deny when a write call's line names one."""
    lines = [line for line in code.split("\n") if len(line) <= _LONG_LINE]
    tainted: set[str] = set()

    def has_path(text: str) -> bool:
        return bool(CODE_PATH_RE.search(text) or _SEGMENT_RE.search(text))

    def is_tainted(text: str) -> bool:
        if has_path(text):
            return True
        return any(re.search(rf"(?<![\w.$]){re.escape(n)}(?!\w)", text) for n in tainted)

    for _ in range(3):
        before = len(tainted)
        for line in lines:
            m = _ASSIGN_RE.match(line)
            if m and is_tainted(m.group(2)) and not re.search(r"\.read|readFile", m.group(2)):
                tainted.update(n.strip() for n in m.group(1).split(",") if n.strip())
        if len(tainted) == before:
            break
    for line in lines:
        for m in _WRITE_CALL_RE.finditer(line):
            if is_tainted(line[m.start() :]):
                return True
    return False
