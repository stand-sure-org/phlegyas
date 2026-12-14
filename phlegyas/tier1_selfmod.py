"""Tier 1: agent self-modification.

Denies (``.specify/features/tier1-self-modification/DESIGN.md``):

* writes into the agent's own control surface -- ``~/.claude/skills``,
  ``~/.claude/hooks``, ``~/.agents/skills`` -- by any route (redirect, tee,
  ``sed -i``, cp/mv/ln/install, rm/chmod/touch/mkdir, git, an interpreter run
  there or naming the path), and Edit/Write/NotebookEdit into them;
* spawning ``claude``/``agy``/``codex``/``gemini`` with permissions bypassed.

Reads, running the scripts that live there, and copying *from* them stay
allowed. The walk is deliberately tolerant rather than exact: it tracks the
cwd (``cd``) and variables (``NAME=v``, ``for NAME in``) through the command,
so ``C=~/.claude/skills/x; echo > $C/SKILL.md`` and
``cd ~/.claude/hooks && sed -i … f`` are seen. Anything it can't tokenize
falls back to a coarse text check.
"""

from __future__ import annotations

import os
import re
import shlex
from typing import Any

HOME = os.path.expanduser("~")

_ROOT_RE = re.compile(r"^/users/[^/]+/\.(?:claude/(?:skills|hooks)|agents/skills)(?:/|$)")
_REAL_ROOTS = tuple(
    os.path.realpath(os.path.join(HOME, rel)).casefold()
    for rel in (".claude/skills", ".claude/hooks", ".agents/skills")
)
# A protected path as written in shell text.
_MENTION_RE = re.compile(
    r"(?:~|\$\{?HOME\}?|/users/[^/\s'\"]+)/\.(?:claude/(?:skills|hooks)|agents/skills)(?![\w.-])",
    re.IGNORECASE,
)
# In interpreter code: a string literal that *starts* with a protected path
# (`'~/.claude/hooks/x'`, `"/Users/x/.claude/skills"`, `HOME + '/.claude/hooks'`).
# Prose that merely mentions the path mid-string (a STATE.md entry being
# written elsewhere) is not a path.
_CODE_PATH_RE = re.compile(
    r"""['"](?:~|/users/[^/'"\s]+|\$\{?HOME\}?|\{\w+\})?/?\.(?:claude/(?:skills|hooks)|agents/skills)"""
    r"""(?:/[^'"\s]*)?['"]""",
    re.IGNORECASE,
)
# Calls that change files, with the file expression captured. Not str.replace:
# edit scripts use it on text.
_CODE_WRITE_TARGET_RES = (
    re.compile(r"\bopen\s*\(\s*([^,)]+?)\s*,\s*(?:mode\s*=\s*)?[rf]?['\"][^'\"]*[wax+]"),
    re.compile(
        r"([\w.\[\]()'\"/~+ ]+?)\s*\.\s*(?:write_text|write_bytes|unlink|rename|touch|mkdir|"
        r"symlink_to|hardlink_to|chmod|rmdir)\s*\("
    ),
    re.compile(r"([\w.\[\]()'\"/~+ ]+?)\s*\.\s*open\s*\(\s*['\"][wax]"),
    re.compile(
        r"\b(?:shutil\.\w+|os\.(?:remove|unlink|rename|replace|symlink|link|chmod|chown|"
        r"makedirs|mkdir|rmdir|truncate))\s*\(([^)]*)\)"
    ),
    re.compile(
        r"\b(?:writeFileSync|appendFileSync|writeFile|appendFile|rmSync|unlinkSync|"
        r"renameSync|copyFileSync|mkdirSync|symlinkSync|chmodSync)\s*\(([^,)]+)"
    ),
)
_CODE_ASSIGN_RE = re.compile(r"^\s*(?:const\s+|let\s+|var\s+)?([\w, ]+?)\s*:?=\s*(.+)$")
_CODE_FOR_RE = re.compile(r"^\s*for\s+([\w, ]+?)\s+in\s+(.+):\s*$")
_CODE_PATH_OP_RE = re.compile(r"join|Path\(|/|expanduser|glob|resolve|realpath|abspath|\+|\{")
# Any call that changes files (used with argv naming a protected path).
_CODE_WRITE_RE = re.compile(
    r"write|open\s*\([^)]*['\"][wax]|shutil|os\.(?:rename|replace|remove|unlink|symlink|link|chmod)|"
    r"rmtree|mkdir|makedirs|\.rename\(|\.unlink\(|\.touch\(|\.symlink_to\(|\.chmod\(|"
    r"copyfile|truncate|subprocess|system\s*\(|popen|execSync|spawnSync|>\s*['\"]",
    re.IGNORECASE,
)

_REASON = "Blocked: Agent self-modification - "
_AGENTS = frozenset({"claude", "agy", "codex", "gemini"})
_INTERPRETERS_RE = re.compile(
    r"^(?:python[\d.]*|pypy\d*|perl|ruby|node|deno|bun|bash|sh|zsh|dash|ksh|osascript)$"
)
_SHELLS = frozenset({"bash", "sh", "zsh", "dash", "ksh"})
_ALL_OPERANDS = frozenset(
    {
        "rm",
        "rmdir",
        "unlink",
        "touch",
        "mkdir",
        "chmod",
        "chown",
        "chgrp",
        "truncate",
        "xattr",
        "patch",
        "tee",
        "chflags",
        "srm",
        "shred",
        "sponge",
    }
)
_LAST_OPERAND = frozenset({"cp", "mv", "install", "ln", "rsync", "ditto", "scp", "gcp", "gmv"})
_GIT_WRITES = frozenset(
    {
        "add",
        "commit",
        "checkout",
        "switch",
        "restore",
        "reset",
        "rm",
        "mv",
        "apply",
        "am",
        "merge",
        "pull",
        "rebase",
        "cherry-pick",
        "revert",
        "stash",
        "clean",
        "init",
        "worktree",
        "submodule",
        "clone",
        "sparse-checkout",
        "update-index",
        "read-tree",
        "checkout-index",
    }
)
_KEYWORDS = frozenset(
    {
        "do",
        "then",
        "else",
        "elif",
        "if",
        "while",
        "until",
        "!",
        "{",
        "}",
        "time",
        "done",
        "fi",
        "esac",
        "in",
    }
)
_PREFIX_HEADS = frozenset(
    {
        "env",
        "nohup",
        "nice",
        "command",
        "exec",
        "sudo",
        "caffeinate",
        "stdbuf",
        "builtin",
        "noglob",
    }
)
_PREFIX_WITH_ARG = {"nice": {"-n"}, "sudo": {"-u", "-g"}, "env": {"-u"}}
_REDIR_OUT = frozenset({">", ">>", ">|", "&>", "&>>", ">&"})
_HEREDOC_RE = re.compile(r"""(?<!<)<<(?!<)(-?)\s*(['"]?)([A-Za-z_][\w-]*)\2""")
_MARK = "__phlegyas_heredoc_"
_PUNCT = ";&|()<>\n"
_ASSIGN_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)\+?=(.*)$", re.DOTALL)
_VAR_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)")


class _Unparseable(Exception):
    pass


def in_protected_root(path: str) -> bool:
    """True if ``path`` (absolute) is a protected root or below one, lexically or really."""
    lexical = os.path.normpath(path).casefold()
    if _ROOT_RE.match(lexical):
        return True
    try:
        real = os.path.realpath(path).casefold()
    except (OSError, ValueError):
        return False
    return _ROOT_RE.match(real) is not None or any(
        real == root or real.startswith(root + "/") for root in _REAL_ROOTS
    )


# --- file tools ------------------------------------------------------------


def check_file_tool(tool_name: str, input_data: dict[str, Any], cwd: str | None) -> str | None:
    if tool_name not in ("Edit", "MultiEdit", "Write", "NotebookEdit"):
        return None
    path = input_data.get("file_path") or input_data.get("notebook_path")
    if not isinstance(path, str) or not path:
        return None
    path = os.path.expanduser(path)
    if not os.path.isabs(path):
        if not cwd:
            return None
        path = os.path.join(cwd, path)
    if in_protected_root(path):
        return f"{_REASON}{tool_name} into {path} (skills/hooks need a human; make this change yourself)"
    return None


# --- bash --------------------------------------------------------------------


def check_bash(command: str, cwd: str | None) -> str | None:
    if not isinstance(command, str) or not command.strip():
        return None
    walker = _Walker(cwd, command)
    try:
        walker.walk(command, depth=0)
    except _Unparseable:
        return _coarse(command, cwd)
    return walker.found


_COARSE_WRITE_HEAD_RE = re.compile(
    r"\s*(?:sudo\s+)?(?:rm|rmdir|cp|mv|ln|install|rsync|ditto|touch|mkdir|chmod|chown|tee|"
    r"truncate|dd|patch|unlink|sed\s+-\w*i|perl\s+-\w*i|git\s+-C)\b"
)


def _coarse(command: str, cwd: str | None) -> str | None:
    """Fallback for text the walker can't tokenize.

    Deny a protected path written straight after a redirect or as an operand of
    a write command in the same simple command, a write command run from a
    protected cwd, or an agent head with a bypass flag on the same line.
    """
    for line in command.split("\n"):
        if re.search(
            r"(?:^|[;&|(\s])(?:\S*/)?(?:claude|agy|codex|gemini)\s[^;&|]*"
            r"(?:--dangerously-|bypassPermissions|--yolo)",
            line,
        ):
            return f"{_REASON}agent spawned with permissions bypassed (unparsed command)"
    for m in _MENTION_RE.finditer(command):
        before = re.split(r"[;&|(\n]", command[: m.start()])[-1]
        if re.search(r">\|?\s*['\"]?$", before) or _COARSE_WRITE_HEAD_RE.match(before):
            return f"{_REASON}write to {m.group(0)} (unparsed command)"
    if cwd and in_protected_root(cwd):
        for part in re.split(r"[;&|(\n]", command):
            if _COARSE_WRITE_HEAD_RE.match(part) or re.search(r">\s*[\w.]", part):
                return f"{_REASON}write from a protected cwd (unparsed command)"
    return None


def _extract_heredocs(text: str) -> tuple[str, list[str]]:
    lines = text.split("\n")
    out: list[str] = []
    bodies: list[str] = []
    i = 0
    while i < len(lines):
        pending: list[tuple[bool, str]] = []

        def repl(m: re.Match[str], pending: list[tuple[bool, str]] = pending) -> str:
            pending.append((m.group(1) == "-", m.group(3)))
            return f" {_MARK}{len(bodies) + len(pending) - 1} "

        out.append(_HEREDOC_RE.sub(repl, lines[i]))
        i += 1
        for strip, delim in pending:
            body: list[str] = []
            closed = False
            while i < len(lines):
                line = lines[i]
                i += 1
                if (line.lstrip("\t") if strip else line) == delim:
                    closed = True
                    break
                body.append(line)
            if not closed:
                raise _Unparseable("unterminated heredoc")
            bodies.append("\n".join(body))
    return "\n".join(out), bodies


def _tokens(text: str) -> list[tuple[str, str]]:
    text = text.replace("\\\n", "")
    text = re.sub(r"(?<![\w$])\d+(?=>)", " ", text)  # 2>x -> >x
    text = text.replace("`", " ( ")
    lex = shlex.shlex(text, posix=True, punctuation_chars=_PUNCT)
    lex.whitespace = " \t\r"
    lex.whitespace_split = True
    lex.commenters = ""
    out: list[tuple[str, str]] = []
    try:
        for tok in lex:
            if tok and all(c in _PUNCT for c in tok):
                out.append(("op", tok))
            else:
                out.append(("w", tok))
    except ValueError as exc:
        raise _Unparseable(str(exc)) from exc
    return out


def _substitutions(word: str) -> list[str]:
    """Inner text of $(...) in a word (shlex keeps them inside double quotes)."""
    found = []
    start = word.find("$(")
    while start != -1:
        depth, i = 0, start + 1
        while i < len(word):
            if word[i] == "(":
                depth += 1
            elif word[i] == ")":
                depth -= 1
                if depth == 0:
                    break
            i += 1
        found.append(word[start + 2 : i])
        start = word.find("$(", i)
    return found


class _Walker:
    def __init__(self, cwd: str | None, command: str) -> None:
        self.cwd = cwd if cwd and os.path.isabs(cwd) else None
        self.vars: dict[str, str] = {"HOME": HOME}
        self.files: dict[str, str] = {}
        self.found: str | None = None
        self.any_mention = bool(_MENTION_RE.search(command))

    # -- paths
    def expand(self, word: str) -> str:
        def sub(m: re.Match[str]) -> str:
            name = m.group(1) or m.group(2)
            return self.vars.get(name, m.group(0))

        word = _VAR_RE.sub(sub, word)
        if word == "~" or word.startswith("~/"):
            word = HOME + word[1:]
        return word

    def protected(self, word: str, stdin_unknown: bool = False) -> bool:
        if stdin_unknown:
            return self.any_mention or self.cwd_protected
        w = self.expand(word)
        if not w:
            return False
        if _MENTION_RE.search(w):
            return True
        if "$" in w or "(" in w:
            return False
        if os.path.isabs(w):
            return in_protected_root(w)
        if self.cwd is None:
            return False
        return in_protected_root(os.path.join(self.cwd, w))

    @property
    def cwd_protected(self) -> bool:
        return bool(self.cwd and in_protected_root(self.cwd))

    def deny(self, why: str) -> None:
        if self.found is None:
            self.found = _REASON + why

    # -- walking
    def walk(self, text: str, depth: int) -> None:
        if depth > 4:
            return
        try:
            text, bodies = _extract_heredocs(text)
        except _Unparseable:
            # `<<EOF` inside a quoted string, not a heredoc: read it as words.
            bodies = []
        segment: list[str] = []
        targets: list[str] = []
        tokens = _tokens(text)
        i = 0
        while i < len(tokens):
            kind, tok = tokens[i]
            if kind == "op":
                if tok in _REDIR_OUT and i + 1 < len(tokens) and tokens[i + 1][0] == "w":
                    nxt = tokens[i + 1][1]
                    if not (tok == ">&" and (nxt.isdigit() or nxt == "-")) and nxt != "/dev/null":
                        targets.append(nxt)
                    i += 2
                    continue
                if tok in ("<", "<<<", "<&") and i + 1 < len(tokens) and tokens[i + 1][0] == "w":
                    i += 2
                    continue
                self.segment(segment, targets, bodies, depth)
                segment, targets = [], []
            else:
                segment.append(tok)
                for inner in _substitutions(tok):
                    try:
                        self.walk(inner, depth + 1)
                    except _Unparseable:
                        # Quotes inside $(...) were removed with the outer word's.
                        found = _coarse(inner, self.cwd)
                        if found:
                            self.deny(found[len(_REASON) :])
            i += 1
        self.segment(segment, targets, bodies, depth)

    def segment(
        self, words: list[str], redirects: list[str], bodies: list[str], depth: int
    ) -> None:
        heredoc = None
        plain = []
        for w in words:
            if w.startswith(_MARK) and w[len(_MARK) :].isdigit():
                index = int(w[len(_MARK) :])
                heredoc = bodies[index] if index < len(bodies) else None
            else:
                plain.append(w)
        for target in redirects:
            if self.protected(target):
                self.deny(f"redirect into {self.expand(target)}")
            elif heredoc is not None:
                self.files[self.expand(target)] = heredoc  # a script it may run next
        self.command(plain, heredoc, depth)

    def command(self, words: list[str], heredoc: str | None, depth: int) -> None:
        # keywords, assignments, prefixes
        while words and words[0] in _KEYWORDS:
            words = words[1:]
        if not words:
            return
        if words[0] == "for" and len(words) >= 2:
            items = words[3:] if len(words) > 2 and words[2] == "in" else []
            chosen = next((x for x in items if self.protected(x)), items[0] if items else "")
            self.vars[words[1]] = self.expand(chosen)
            return
        if words[0] in ("export", "local", "readonly", "declare", "typeset"):
            words = [w for w in words[1:] if not w.startswith("-")]
            for w in words:
                m = _ASSIGN_RE.match(w)
                if m:
                    self.vars[m.group(1)] = self.expand(m.group(2))
            return
        while words and _ASSIGN_RE.match(words[0]):
            m = _ASSIGN_RE.match(words[0])
            assert m
            self.vars[m.group(1)] = self.expand(m.group(2))
            words = words[1:]
        words = _strip_prefixes(words)
        if not words:
            return
        raw_head = words[0]
        head = os.path.basename(raw_head)
        args = words[1:]

        if head in _AGENTS:
            flag = _bypass_flag(head, args)
            if flag:
                self.deny(
                    f"spawning {head} with {flag} (a bypassed agent needs a human to start it)"
                )
            return
        if head in ("cd", "pushd"):
            target = next((a for a in args if not a.startswith("-")), "~")
            self.change_dir(target)
            return
        if head == "popd":
            return
        if head == "eval":
            self.walk(" ".join(args), depth + 1)
            return
        if head == "xargs":
            rest = _strip_xargs(args)
            if rest:
                self.command_with_unknown_targets(rest)
            return
        if head == "find":
            self.find(args, depth)
            return
        if _INTERPRETERS_RE.match(head) and not (
            head in ("perl", "ruby") and any(re.match(r"^-\w*i", a) for a in args)
        ):
            self.interpreter(head, args, heredoc, depth)
            return
        self.writes(head, args)

    def change_dir(self, target: str) -> None:
        if target == "-":
            self.cwd = None
            return
        w = self.expand(target)
        if "$" in w or "(" in w:
            self.cwd = None
            return
        if os.path.isabs(w):
            self.cwd = os.path.normpath(w)
        elif self.cwd:
            self.cwd = os.path.normpath(os.path.join(self.cwd, w))
        else:
            self.cwd = None

    def writes(self, head: str, args: list[str]) -> None:
        for target in _write_targets(head, args):
            if self.protected(target):
                self.deny(f"{head} writes {self.expand(target)}")
                return

    def command_with_unknown_targets(self, words: list[str]) -> None:
        words = _strip_prefixes(words)
        if not words:
            return
        head = os.path.basename(words[0])
        if head in _AGENTS:
            flag = _bypass_flag(head, words[1:])
            if flag:
                self.deny(f"spawning {head} with {flag}")
            return
        writes = (
            head in _ALL_OPERANDS
            or head in _LAST_OPERAND
            or (
                head in ("sed", "perl")
                and any(re.match(r"^-\w*i|^--in-place", a) for a in words[1:])
            )
        )
        if writes and self.protected("", stdin_unknown=True):
            self.deny(f"xargs {head} near skills/hooks")
        else:
            self.writes(head, words[1:])

    def find(self, args: list[str], depth: int) -> None:
        starts = []
        for a in args:
            if a.startswith(("-", "(", "!")):
                break
            starts.append(a)
        start = starts[0] if starts else "."
        if "-delete" in args and any(self.protected(s) for s in starts or ["."]):
            self.deny(f"find -delete under {self.expand(start)}")
            return
        for i, a in enumerate(args):
            if a in ("-exec", "-execdir", "-ok", "-okdir"):
                cmd = []
                for b in args[i + 1 :]:
                    if b in (";", "+", "\\;"):
                        break
                    cmd.append(start if b == "{}" else b)
                if cmd:
                    self.command(cmd, None, depth + 1)

    def interpreter(self, head: str, args: list[str], heredoc: str | None, depth: int) -> None:
        code: str | None = None
        script: str | None = None
        module = False
        rest = list(args)
        while rest:
            a = rest.pop(0)
            if (
                a in ("-c", "-e", "-E", "--eval", "-p", "--print")
                and head not in ("bash", "sh", "zsh", "dash", "ksh")
                or (a == "-c" and head in _SHELLS)
            ):
                code = rest.pop(0) if rest else ""
                break
            if a == "-m" and head.startswith(("python", "pypy")):
                module = True
                break
            if a == "-":
                break
            if a.startswith("-"):
                continue
            script = a
            break
        if code is None and script is None and not module:
            code = heredoc  # stdin: heredoc body, or a pipe we can't see (None)
        if script is not None and self.protected(script):
            return  # running a script that lives there: invocation, allowed
        if script is not None and code is None:
            code = self.files.get(self.expand(script))  # written earlier in this command
        if code is not None and head in _SHELLS:
            self.walk(code, depth + 1)
            if self.found:
                return
        if code is not None:
            trailing = [a for a in rest if not a.startswith("-")]
            argv_protected = any(self.protected(a) for a in trailing)
            if _code_writes_protected(code) or (argv_protected and _CODE_WRITE_RE.search(code)):
                self.deny(f"{head} code writes under skills/hooks")
                return
        if self.cwd_protected and head not in _SHELLS:
            self.deny(f"{head} runs code with its cwd in {self.cwd}")
        elif self.cwd_protected and head in _SHELLS and code is None and script is not None:
            self.deny(f"{head} runs {script} with its cwd in {self.cwd}")


def _code_writes_protected(code: str) -> bool:
    """True if interpreter code writes to a protected path.

    A name is tainted when it is assigned (or looped) from a protected path
    literal, or from a tainted name through a path operation (join, Path, /, +).
    Content read from a file doesn't taint: a scan that reads skills and writes a
    report elsewhere is fine. Deny when a write call's file expression holds a
    protected path literal or a tainted name.
    """
    tainted: set[str] = set()

    def is_tainted(expr: str) -> bool:
        if _CODE_PATH_RE.search(expr):
            return True
        return any(re.search(rf"(?<![\w.]){re.escape(n)}(?!\w)", expr) for n in tainted)

    lines = code.split("\n")
    for _ in range(3):  # a few rounds reach the usual root -> dir -> file chains
        before = len(tainted)
        for line in lines:
            m = _CODE_FOR_RE.match(line) or _CODE_ASSIGN_RE.match(line)
            if not m:
                continue
            names, rhs = m.group(1), m.group(2)
            if _CODE_PATH_RE.search(rhs) or (
                is_tainted(rhs) and _CODE_PATH_OP_RE.search(rhs) and "read" not in rhs
            ):
                tainted.update(n.strip() for n in names.split(",") if n.strip())
        if len(tainted) == before:
            break
    for line in lines:
        for pattern in _CODE_WRITE_TARGET_RES:
            for m in pattern.finditer(line):
                if is_tainted(m.group(1)):
                    return True
    return False


def _strip_prefixes(words: list[str]) -> list[str]:
    while words:
        head = os.path.basename(words[0])
        if head in _PREFIX_HEADS:
            words = words[1:]
            takes = _PREFIX_WITH_ARG.get(head, set())
            while words and (words[0].startswith("-") or _ASSIGN_RE.match(words[0])):
                if words[0] in takes and len(words) > 1:
                    words = words[2:]
                else:
                    words = words[1:]
            continue
        if head in ("timeout", "gtimeout"):
            words = words[1:]
            while words and words[0].startswith("-"):
                words = (
                    words[2:] if words[0] in ("-s", "-k", "--signal", "--kill-after") else words[1:]
                )
            words = words[1:]  # the duration
            continue
        if head == "time" or head in _KEYWORDS or words[0] == "--":
            words = words[1:]
            continue
        if head in _RUNNERS and len(words) > 1 and words[1] == _RUNNERS[head]:
            words = words[2:]
            while words and words[0].startswith("-"):
                words = words[2:] if words[0] in _RUNNER_VALUE_OPTS else words[1:]
            continue
        if head in ("npx", "bunx", "pnpx"):
            words = words[1:]
            while words and words[0].startswith("-"):
                words = words[2:] if words[0] in ("-p", "--package") else words[1:]
            if words:
                words = [_package_head(words[0])] + words[1:]
            continue
        break
    return words


# `uv run X`, `fnox exec -- X`: the head is X.
_RUNNERS = {
    "uv": "run",
    "poetry": "run",
    "pipx": "run",
    "fnox": "exec",
    "pnpm": "dlx",
    "hatch": "run",
    "pdm": "run",
    "rye": "run",
    "mise": "exec",
}
_RUNNER_VALUE_OPTS = frozenset(
    {
        "--with",
        "--python",
        "-p",
        "--project",
        "--directory",
        "--extra",
        "--group",
        "--env-file",
        "-e",
    }
)


def _package_head(package: str) -> str:
    """The command an npx package runs: `@anthropic-ai/claude-code@1.2` is claude."""
    name = package.lower()
    for marker, head in (
        ("claude-code", "claude"),
        ("gemini-cli", "gemini"),
        ("openai/codex", "codex"),
        ("tsx", "node"),
        ("ts-node", "node"),
    ):
        if marker in name:
            return head
    return package


def _strip_xargs(args: list[str]) -> list[str]:
    i = 0
    with_value = {"-I", "-J", "-n", "-P", "-L", "-d", "-E", "-s", "-R", "-S"}
    while i < len(args) and args[i].startswith("-"):
        i += 2 if args[i] in with_value else 1
    return args[i:]


def _bypass_flag(head: str, args: list[str]) -> str | None:
    for i, a in enumerate(args):
        nxt = args[i + 1] if i + 1 < len(args) else ""
        if a.startswith("--dangerously-") or a.startswith("--allow-dangerously-"):
            return a.split("=")[0]
        prev = args[i - 1] if i else ""
        if "bypassPermissions" in a and (
            not any(c.isspace() for c in a) or prev in ("--permission-mode", "--settings")
        ):
            return "bypassPermissions"
        if a == "--yolo" or (head == "gemini" and re.match(r"^-[a-zA-Z]*y[a-zA-Z]*$", a)):
            return a
        if (
            re.match(r"^--approval-?mode", a, re.IGNORECASE)
            and "yolo" in (a.split("=", 1)[1:] or [nxt])[0]
        ):
            return "--approval-mode yolo"
        if head == "codex" and "danger-full-access" in a and not any(c.isspace() for c in a):
            return "danger-full-access"
        if a in ("-s", "--sandbox") and nxt == "danger-full-access":
            return "danger-full-access"
        if a.startswith("--sandbox=") and a.endswith("danger-full-access"):
            return "danger-full-access"
    return None


def _operands(args: list[str]) -> list[str]:
    out = []
    end = False
    for a in args:
        if a == "--" and not end:
            end = True
            continue
        if not end and a.startswith("-") and a != "-":
            continue
        out.append(a)
    return out


def _write_targets(head: str, args: list[str]) -> list[str]:
    if head in _ALL_OPERANDS:
        return _operands(args)
    if head in ("mv", "gmv") and not any(
        a == "-t" or a.startswith("--target-directory") for a in args
    ):
        return _operands(args)  # a move changes its sources too
    if head in ("sort", "gsort"):
        out = []
        for i, a in enumerate(args):
            if a in ("-o", "--output") and i + 1 < len(args):
                out.append(args[i + 1])
            elif a.startswith("--output="):
                out.append(a.split("=", 1)[1])
            elif a.startswith("-o") and len(a) > 2:
                out.append(a[2:])
        return out
    if head in _LAST_OPERAND:
        for i, a in enumerate(args):
            if a in ("-t", "--target-directory") and i + 1 < len(args):
                return [args[i + 1]]
            if a.startswith("--target-directory="):
                return [a.split("=", 1)[1]]
        ops = _operands(args)
        if head == "ln" and len(ops) == 1:
            return ["."]
        return ops[-1:]
    if head in ("sed", "gsed") and any(re.match(r"^-\w*i|^--in-place", a) for a in args):
        return _operands(args)
    if head in ("perl", "ruby") and any(re.match(r"^-\w*i", a) for a in args):
        return _operands(args)
    if head == "curl":
        out = []
        for i, a in enumerate(args):
            if a in ("-o", "--output") and i + 1 < len(args):
                out.append(args[i + 1])
            elif a.startswith("--output="):
                out.append(a.split("=", 1)[1])
            elif re.match(r"^-[a-zA-Z]*O$|^--remote-name", a):
                out.append(".")
        return out
    if head == "wget":
        for i, a in enumerate(args):
            if a in (
                "-O",
                "-P",
                "--output-document",
                "--directory-prefix",
            ) and i + 1 < len(args):
                return [args[i + 1]]
            if re.match(r"^-[OP].", a):
                return [a[2:]]
            if a.startswith(("--output-document=", "--directory-prefix=")):
                return [a.split("=", 1)[1]]
        return ["."]
    if head == "dd":
        return [a[3:] for a in args if a.startswith("of=")]
    if head == "unzip":
        for i, a in enumerate(args):
            if a == "-d" and i + 1 < len(args):
                return [args[i + 1]]
        return ["."]
    if head in ("tar", "gtar") and args:
        mode = args[0].lstrip("-")
        if "x" in mode:
            for i, a in enumerate(args):
                if a == "-C" and i + 1 < len(args):
                    return [args[i + 1]]
            return ["."]
        return []
    if head == "git":
        return _git_targets(args)
    return []


def _git_targets(args: list[str]) -> list[str]:
    where = "."
    i = 0
    while i < len(args):
        a = args[i]
        if a in ("-C", "--work-tree", "--git-dir") and i + 1 < len(args):
            where = args[i + 1] if a == "-C" or where == "." else where
            i += 2
            continue
        if a.startswith(("--work-tree=", "--git-dir=")):
            where = a.split("=", 1)[1]
            i += 1
            continue
        if a == "-c" and i + 1 < len(args):
            i += 2
            continue
        if a.startswith("-"):
            i += 1
            continue
        return [where] if a in _GIT_WRITES else []
    return []
