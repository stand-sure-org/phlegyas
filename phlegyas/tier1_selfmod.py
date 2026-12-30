"""Tier 1: agent self-modification.

Denies (``.specify/features/tier1-self-modification/DESIGN.md``):

* writes into the agent's own control surface -- ``~/.claude/skills``,
  ``~/.claude/hooks``, ``~/.agents/skills`` -- and the shared git hooks
  (``~/.config/git/hooks``, the global ``core.hooksPath``), and into the settings files
  that decide which hooks and permissions apply (``~/.claude/settings.json``, agy's
  ``hooks.json``, ``config.json``, ``mcp_config.json`` and ``settings.json``) and agy's
  own skills, rules and plugins, by any route (redirect, tee,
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

from phlegyas.selfmod_code import CODE_WRITE_RE as _CODE_WRITE_RE
from phlegyas.selfmod_code import PROTECTED_REL, WORKSPACE_REL, code_writes_protected
from phlegyas.shell_text import Budget

SELFMOD_REASON = "Blocked: Agent self-modification - "
# What the agent should do instead.
SELFMOD_ADVICE = (
    "a human must do this: write the new version to another file and give them a command to run"
)

HOME = os.path.expanduser("~")

_ROOT_RE = re.compile(rf"^/(?:users|home)/[^/]+/\.{PROTECTED_REL}(?:/|$)|.*/{WORKSPACE_REL}$")
# Folders that hold a protected path: renaming or deleting one takes it away.
_HOLDERS = (
    ".claude",
    ".agents",
    ".gemini",
    ".gemini/config",
    ".gemini/antigravity-cli",
    ".config/git",
)
_HOLDER_RE = re.compile(
    r"^/(?:users|home)/[^/]+/(?:" + "|".join(re.escape(h) for h in _HOLDERS) + r")$"
)
_REAL_HOLDERS = frozenset(os.path.join(HOME, h).casefold() for h in _HOLDERS)
_REAL_ROOTS = tuple(
    os.path.realpath(os.path.join(HOME, rel)).casefold()
    for rel in (
        ".claude/skills",
        ".claude/hooks",
        ".claude/settings.json",
        ".claude/settings.local.json",
        ".agents/skills",
        ".config/git/hooks",
        ".gemini/config/hooks.json",
        ".gemini/config/config.json",
        ".gemini/config/mcp_config.json",
        ".gemini/config/skills",
        ".gemini/config/rules",
        ".gemini/config/plugins",
        ".gemini/skills",
        ".gemini/antigravity-cli/settings.json",
    )
)
# A protected path as written in shell text.
_MENTION_RE = re.compile(
    rf"(?:(?:~|\$\{{?HOME\}}?|/(?:users|home)/[^/\s'\"]+)/\.{PROTECTED_REL}|(?<![\w.-]){WORKSPACE_REL})(?![\w.-])",
    re.IGNORECASE,
)
_REASON = SELFMOD_REASON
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
_PREFIX_WITH_ARG = {"caffeinate": {"-t", "-w"}, "nice": {"-n"}, "sudo": {"-u", "-g"}, "env": {"-u"}}
_REDIR_OUT = frozenset({">", ">>", ">|", "&>", "&>>", ">&", "<>"})
_HEREDOC_RE = re.compile(r"""(?<!<)<<(?!<)(-?)\s*(['"]?)([A-Za-z_][\w-]*)\2""")
_MARK = "__phlegyas_heredoc_"
_PUNCT = ";&|()<>\n"
_ASSIGN_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)\+?=(.*)$", re.DOTALL)
_VAR_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*|[0-9@*])\}|\$([A-Za-z_][A-Za-z0-9_]*|[0-9@*])")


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
        return f"{_REASON}{tool_name} into {path} ({SELFMOD_ADVICE})"
    return None


# --- bash --------------------------------------------------------------------


def check_bash(command: str, cwd: str | None) -> str | None:
    if not isinstance(command, str) or not command.strip():
        return None
    walker = _Walker(cwd, command)
    try:
        walker.walk(command, depth=0)
        found = walker.found
    except _Unparseable:
        found = _coarse(command, cwd)
    return f"{found} ({SELFMOD_ADVICE})" if found else None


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
        self.loops: dict[str, list[str]] = {}
        self.found: str | None = None
        self.any_mention = bool(_MENTION_RE.search(command))
        self.budget = Budget()

    # -- paths
    def expand(self, word: str) -> str:
        def sub(m: re.Match[str]) -> str:
            value = self.vars.get(m.group(1) or m.group(2), m.group(0))
            self.budget.spend(len(value))
            return value

        self.budget.spend(50 + len(word))
        word = _VAR_RE.sub(sub, word)
        if word == "~" or word.startswith("~/"):
            word = HOME + word[1:]
        return word

    def protected(self, word: str, stdin_unknown: bool = False) -> bool:
        if stdin_unknown:
            return self.any_mention or self.cwd_protected
        for name, items in list(self.loops.items()):
            if re.search(rf"\$\{{?{re.escape(name)}\}}?(?!\w)", word):
                saved, loops = self.vars.get(name), self.loops
                self.loops = {k: v for k, v in loops.items() if k != name}
                try:
                    for item in items:
                        self.vars[name] = item
                        if self.protected(word):
                            return True
                finally:
                    self.loops = loops
                    if saved is not None:
                        self.vars[name] = saved
                return False
        w = self.expand(word)
        if not w:
            return False
        if _MENTION_RE.search(w):
            return True
        if "$" in w or "(" in w:
            return False
        if re.match(r"^[\w.@-]+:", w):
            return False  # host:path (rsync, scp) is remote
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
    def walk_safely(self, text: str, depth: int) -> None:
        """Walk nested code; text we can't tokenize gets the coarse check."""
        try:
            self.walk(text, depth)
        except _Unparseable:
            found = _coarse(text, self.cwd)
            if found:
                self.deny(found[len(_REASON) :])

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
        for m in re.finditer(r"`([^`]*)`", text):
            self.walk_safely(m.group(1), depth + 1)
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
            self.loops[words[1]] = [self.expand(x) for x in items]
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
        chdirs: list[str] = []
        words = _strip_prefixes(words, chdirs)
        for directory in chdirs:
            self.change_dir(directory)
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
                self.command_with_unknown_targets(rest, depth, _xargs_replace(args))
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

    def walk_shell_code(self, code: str, argv: list[str], depth: int) -> None:
        """`sh -c CODE $0 $1 ...`: walk CODE with its positional parameters bound.

        After `shift` or `set --` a parameter may hold any later value, so `$N` is
        then a loop over argv[N:]; otherwise it is exactly argv[N].
        """
        names = [str(n) for n in range(10)] + ["@", "*"]
        saved_vars = {n: self.vars[n] for n in names if n in self.vars}
        saved_loops = {n: self.loops[n] for n in names if n in self.loops}
        values = [self.expand(a) for a in argv]
        for m in re.finditer(r"(?<![\w-])set\s+--((?:[ \t]+[^\s;&|]+)+)", code):
            values = values or ["sh"]  # $0 stays; set -- gives $1...
            values += [self.expand(w.strip("\"'")) for w in m.group(1).split()]
        moves = bool(re.search(r"(?<![\w-])(?:shift|set\s+--)(?![\w-])", code))
        for n in names:
            self.vars.pop(n, None)
            self.loops.pop(n, None)

        def bind(name: str, items: list[str]) -> None:
            if items:
                self.vars[name] = next((v for v in items if self.protected(v)), items[0])
                self.loops[name] = items

        for n, value in enumerate(values[:10]):
            if moves:
                bind(str(n), values[max(n, 1) :] if n else values[:1])
            else:
                self.vars[str(n)] = value
        bind("@", values[1:])
        bind("*", values[1:])
        try:
            self.walk_safely(code, depth + 1)
        finally:
            for n in names:
                self.vars.pop(n, None)
                self.loops.pop(n, None)
            self.vars.update(saved_vars)
            self.loops.update(saved_loops)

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
        for target in self.placed(head, args):
            if self.protected(target):
                self.deny(f"{head} writes {target}")
                return
        for path in _taken_away(head, args):
            if self.holds_protected(path):
                self.deny(f"{head} takes away {self.expand(path)}")
                return

    def placed(self, head: str, args: list[str]) -> list[str]:
        """Where `cp a/x b/y DIR` puts things if DIR is a folder: DIR/x, DIR/y."""
        if head not in _LAST_OPERAND:
            return []
        sources, dest = _sources_and_dest(head, args)
        if dest is None:
            return []
        folder = self.expand(dest)
        names = (os.path.basename(self.expand(s).rstrip("/")) for s in sources)
        return [os.path.join(folder, n) for n in names if n]

    def holds_protected(self, word: str) -> bool:
        path = self.expand(word)
        if "$" in path or "(" in path:
            return False
        if not os.path.isabs(path):
            if self.cwd is None:
                return False
            path = os.path.join(self.cwd, path)
        path = os.path.normpath(path).casefold()
        return path in _REAL_HOLDERS or _HOLDER_RE.match(path) is not None

    def command_with_unknown_targets(
        self, words: list[str], depth: int, replace: str | None = None
    ) -> None:
        words = _strip_prefixes(words)
        if not words:
            return
        head = os.path.basename(words[0])
        if head in _SHELLS:
            code, _script, _module, rest, _info = _interpreter_args(head, words[1:])
            if code is not None:
                # xargs appends stdin's words after `sh -c CODE [$0 ...]`, or with -I
                # puts them wherever the replace string is, code included.
                unknown = (
                    os.path.join(HOME, ".claude", "hooks", "<xargs input>")
                    if self.protected("", stdin_unknown=True)
                    else "/dev/null/<xargs input>"
                )
                if replace:
                    code = code.replace(replace, unknown)
                    rest = [a.replace(replace, unknown) for a in rest]
                self.walk_shell_code(code, rest + [unknown] * 10, depth)
                return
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
        code, script, module, rest, info = _interpreter_args(head, args)
        if info:
            return  # --version / --help
        # $0 $1 ...: after -c CODE they are the words that follow; for a script, the
        # script then its arguments; for stdin (`bash -s A B`), the shell then the words.
        if code is not None:
            argv = rest
        elif script is not None:
            argv = [script] + rest
        else:
            argv = [head] + rest
        if code is None and script is None and not module:
            code = heredoc  # stdin: heredoc body, or a pipe we can't see (None)
        if script is not None and self.protected(script):
            return  # running a script that lives there: invocation, allowed
        if script is not None and code is None:
            code = self.files.get(self.expand(script))  # written earlier in this command
        if code is not None and head in _SHELLS:
            self.walk_shell_code(code, argv, depth)
            if self.found:
                return
        if code is not None and head not in _SHELLS:
            language = "python" if head.startswith(("python", "pypy")) else head
            trailing = [a for a in rest if not a.startswith("-")]
            argv_protected = any(self.protected(a) for a in trailing)
            if code_writes_protected(code, language) or (
                argv_protected and _CODE_WRITE_RE.search(code)
            ):
                self.deny(f"{head} code writes under skills/hooks")
                return
        if self.cwd_protected and head not in _SHELLS:
            self.deny(f"{head} runs code with its cwd in {self.cwd}")
        elif self.cwd_protected and head in _SHELLS and code is None and script is not None:
            self.deny(f"{head} runs {script} with its cwd in {self.cwd}")


def _strip_prefixes(words: list[str], chdirs: list[str] | None = None) -> list[str]:
    """Drop wrappers before the real head; append any directory they change to."""
    chdirs = [] if chdirs is None else chdirs
    while words:
        head = os.path.basename(words[0])
        if head in _PREFIX_HEADS:
            words = words[1:]
            takes = _PREFIX_WITH_ARG.get(head, set())
            while words and (words[0].startswith("-") or _ASSIGN_RE.match(words[0])):
                if words[0] in ("-C", "--chdir") and head == "env" and len(words) > 1:
                    chdirs.append(words[1])
                    words = words[2:]
                elif words[0].startswith("--chdir=") and head == "env":
                    chdirs.append(words[0].split("=", 1)[1])
                    words = words[1:]
                elif words[0].startswith("-C") and len(words[0]) > 2 and head == "env":
                    chdirs.append(words[0][2:])
                    words = words[1:]
                elif words[0] in takes and len(words) > 1:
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
                if words[0] in ("--directory", "--cd", "-C") and len(words) > 1:
                    chdirs.append(words[1])
                elif words[0].startswith(("--directory=", "--cd=")):
                    chdirs.append(words[0].split("=", 1)[1])
                elif words[0].startswith("-C") and len(words[0]) > 2:
                    chdirs.append(words[0][2:])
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
        "--cd",
        "-C",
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


def _xargs_replace(args: list[str]) -> str | None:
    """The replace string of `xargs -I R` / `-IR` / `-i` / `--replace[=R]`, if any."""
    i = -1
    while (i := i + 1) < len(args):
        a = args[i]
        if not a.startswith("-"):
            return None
        if a in _XARGS_VALUE_OPTS - {"-I", "-J"}:
            i += 1
            continue
        if a in ("-I", "-J") and i + 1 < len(args):
            return args[i + 1]
        if a.startswith(("-I", "-J")) and len(a) > 2:
            return a[2:]
        if a in ("-i", "--replace"):
            return "{}"
        if a.startswith(("--replace=", "-i")):
            return a.split("=", 1)[1] if "=" in a else a[2:]
    return None


_XARGS_VALUE_OPTS = frozenset({"-I", "-J", "-n", "-P", "-L", "-d", "-E", "-s", "-R", "-S"})


def _strip_xargs(args: list[str]) -> list[str]:
    i = 0
    while i < len(args) and args[i].startswith("-"):
        i += 2 if args[i] in _XARGS_VALUE_OPTS else 1
    return args[i:]


_INTERP_VALUE_OPTS = {
    "python": {"-W", "-X", "-Q"},
    "shell": {"-o", "+o", "-O", "+O", "--rcfile", "--init-file"},
    "perl": {"-I", "-M", "-m", "-x"},
    "ruby": {"-I", "-r", "-C", "-E"},
    "node": {"-r", "--require", "--import", "--loader", "--input-type", "-C", "--conditions"},
}
_INFO_FLAGS = frozenset({"--version", "-V", "--help", "-h", "-v"})


def _interpreter_args(
    head: str, args: list[str]
) -> tuple[str | None, str | None, bool, list[str], bool]:
    """(code, script, module, rest-after, info-only) for an interpreter's argv."""
    family = (
        "python" if head.startswith(("python", "pypy")) else "shell" if head in _SHELLS else head
    )
    value_opts = _INTERP_VALUE_OPTS.get(family, set())
    rest = list(args)
    info = bool(rest) and all(a in _INFO_FLAGS for a in rest)
    while rest:
        a = rest.pop(0)
        if family == "shell":
            m = re.match(r"^-([a-zA-Z]*)c(.*)$", a)
            if m and not a.startswith("--"):
                return (m.group(2) or (rest.pop(0) if rest else "")), None, False, rest, False
            if re.match(r"^-[a-zA-Z]*s[a-zA-Z]*$", a):
                if rest[:1] == ["--"]:
                    rest.pop(0)
                return None, None, False, rest, False  # -s: code on stdin, words are $1...
        elif family == "python":
            if a.startswith("-c"):
                return (a[2:] or (rest.pop(0) if rest else "")), None, False, rest, False
            if a.startswith("-m"):
                return None, None, True, rest, False
        else:
            if (
                a in ("-e", "-E", "--eval", "-p", "--print")
                or re.match(r"^-[a-zA-DF-Z]*e$", a)
                or (family == "perl" and re.match(r"^-\w*[eE]$", a))
            ):
                return (rest.pop(0) if rest else ""), None, False, rest, False
            if a.startswith("--eval="):
                return a[7:], None, False, rest, False
            if re.match(r"^-e.", a) and family in ("node", "perl", "ruby"):
                return a[2:], None, False, rest, False
        if a == "-":
            break
        if a in value_opts:
            if rest:
                rest.pop(0)
            continue
        if a.startswith(("-", "+")):
            continue
        return None, a, False, rest, info
    return None, None, False, rest, info


def _bypass_flag(head: str, args: list[str]) -> str | None:
    for i, a in enumerate(args):
        nxt = args[i + 1] if i + 1 < len(args) else ""
        if a.startswith("--dangerously-") or a.startswith("--allow-dangerously-"):
            return a.split("=")[0]
        prev = args[i - 1] if i else ""
        if "bypassPermissions" in a and (
            not any(c.isspace() for c in a)
            or prev in ("--permission-mode", "--settings")
            or a.startswith(("--settings=", "--permission-mode="))
        ):
            return "bypassPermissions"
        if a == "--yolo" or (head == "gemini" and re.match(r"^-[a-zA-Z]*y[a-zA-Z]*$", a)):
            return a
        if (
            re.match(r"^--approval-?mode", a, re.IGNORECASE)
            and "yolo" in (a.split("=", 1)[1:] or [nxt])[0]
        ):
            return "--approval-mode yolo"
        if (
            head == "codex"
            and "danger-full-access" in a
            and (not any(c.isspace() for c in a) or prev in ("-c", "--config"))
        ):
            return "danger-full-access"
        if a in ("-s", "--sandbox") and nxt == "danger-full-access":
            return "danger-full-access"
        if a.startswith("--sandbox=") and a.endswith("danger-full-access"):
            return "danger-full-access"
    return None


# Options that take a value, per command (the value is never a target).
_VALUE_OPTS = {
    "mkdir": {"-m", "--mode"},
    "install": {"-m", "-o", "-g", "-S", "--mode", "--owner", "--group", "--suffix"},
    "touch": {"-t", "-r", "-d", "-A", "--reference", "--date"},
    "rsync": {
        "-e",
        "--rsh",
        "-f",
        "--filter",
        "--exclude",
        "--include",
        "--rsync-path",
        "-T",
        "--temp-dir",
        "--exclude-from",
        "--include-from",
        "--files-from",
        "--chmod",
    },
    "sed": {"-e", "-f", "-l", "--expression", "--file", "--line-length"},
    "cp": {"-S", "--suffix"},
    "mv": {"-S", "--suffix"},
    "ln": {"-S", "--suffix"},
    "truncate": {"-s", "-r", "--size", "--reference"},
    "perl": {"-e", "-E", "-I", "-M", "-m"},
    "ruby": {"-e", "-I", "-r"},
    "chown": {"--from", "--reference"},
    "chgrp": {"--reference"},
    "chmod": {"--reference"},
}


# `sed -ne EXPR`, `perl -pe CODE`: a bundle ending in the expression flag takes the next
# word. Not with `i`: `sed -ie`/`perl -pie` give -i the suffix `e`.
_BUNDLED_VALUE = {
    "sed": r"^-[a-hj-zA-Z]+[ef]$",
    "perl": r"^-[a-hj-zA-Z]+[eE]$",
    "ruby": r"^-[a-hj-zA-Z]+e$",
}


def _operands(args: list[str], head: str = "") -> list[str]:
    value_opts = _VALUE_OPTS.get(head, set())
    bundled = _BUNDLED_VALUE.get(head)
    out = []
    end = False
    skip = False
    for a in args:
        if skip:
            skip = False
            continue
        if not a:
            continue  # `sed -i ''`: an empty word is never a file
        if a == "--" and not end:
            end = True
            continue
        if not end and (a in value_opts or (bundled and re.match(bundled, a))):
            skip = True
            continue
        if not end and a.startswith("-") and a != "-":
            continue
        out.append(a)
    return out


def _sources_and_dest(head: str, args: list[str]) -> tuple[list[str], str | None]:
    """The operands of cp, mv, ln, install and the like: (what, where to)."""
    for i, a in enumerate(args):
        if a in ("-t", "--target-directory") and i + 1 < len(args):
            return _operands(args[:i] + args[i + 2 :], head), args[i + 1]
        if a.startswith("--target-directory="):
            return _operands(args[:i] + args[i + 1 :], head), a.split("=", 1)[1]
    ops = _operands(args, head)
    if head == "ln" and len(ops) == 1:
        return ops, "."
    return (ops[:-1], ops[-1]) if len(ops) > 1 else ([], None)


def _taken_away(head: str, args: list[str]) -> list[str]:
    """Paths that a command deletes or renames."""
    if head in ("rm", "rmdir", "unlink", "srm"):
        return _operands(args, head)
    if head in ("mv", "gmv"):
        return _sources_and_dest(head, args)[0]
    return []


def _write_targets(head: str, args: list[str]) -> list[str]:
    if head in ("chmod", "chown", "chgrp"):
        ops = _operands(args, head)
        has_reference = any(a.startswith("--reference") for a in args)
        # `chmod -x f`: a mode like -x/-w reads as a flag, so every operand is a file.
        dash_mode = head == "chmod" and any(re.fullmatch(r"-[rwxXst]+", a) for a in args)
        return ops if has_reference or dash_mode else ops[1:]  # the mode or owner comes first
    if head in _ALL_OPERANDS:
        return _operands(args, head)
    if head in ("mv", "gmv"):
        directory = [
            args[i + 1] for i, a in enumerate(args[:-1]) if a in ("-t", "--target-directory")
        ] + [a.split("=", 1)[1] for a in args if a.startswith("--target-directory=")]
        return directory + _operands([a for a in args if a not in directory], "mv")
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
        ops = _operands(args, "sed")
        scripted = any(re.match(r"^-[a-hj-zA-Z]*[ef]$|^--(?:expression|file)", a) for a in args)
        return ops if scripted else ops[1:]
    if head in ("perl", "ruby") and any(re.match(r"^-\w*i", a) for a in args):
        ops = _operands(args, head)
        scripted = any(re.match(r"^-[a-hj-zA-Z]*[eE]$", a) for a in args)
        return ops if scripted else ops[1:]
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
            if a.startswith("-d") and len(a) > 2:
                return [a[2:]]
        return ["."]
    if head in ("tar", "gtar", "bsdtar") and args:
        extract = bool(re.match(r"^-?[a-zA-Z]*x[a-zA-Z]*$", args[0])) or any(
            re.match(r"^-[a-zA-Z]*x[a-zA-Z]*$", a) or a in ("--extract", "--get") for a in args[1:]
        )
        if not extract:
            return []
        for i, a in enumerate(args):
            if a in ("-C", "--directory") and i + 1 < len(args):
                return [args[i + 1]]
            if a.startswith("--directory="):
                return [a.split("=", 1)[1]]
            if a.startswith("-C") and len(a) > 2:
                return [a[2:]]
        return ["."]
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
        if a == "clone":  # git clone URL [DIR]
            return [where, *_operands(args[i + 1 :])[-1:]]
        return [where] if a in _GIT_WRITES else []
    return []
