"""Tier 1: deny agents bypassing git hooks.

The global hooks (``core.hooksPath``) guard commits and pushes; an agent must not
switch them off for itself. Denied, on git commands only:

- skipping hooks: ``commit -n`` / ``--no-verify``; ``--no-verify`` on push, merge,
  rebase and am (``push -n`` is a dry run and ``rebase -n`` is ``--no-stat``);
- other hooks: ``core.hooksPath`` set by ``-c``, ``--config-env``, ``GIT_CONFIG_*``
  or ``git config``, or a different global config (``GIT_CONFIG_GLOBAL``,
  ``HOME``, ``XDG_CONFIG_HOME``) in front of git;
- the hooks' escape hatches, ``SKIP=`` and ``ALLOW_*=``, in front of git (or
  exported earlier in the same command);
- writes to the hooks' own switches, ``hooks.*``;
- the same through config includes (``include.path``, ``includeIf.*.path``) or an
  alias whose text skips hooks (``alias.ci='commit -n'``).

Variables assigned or exported earlier in the command are followed, as are
``bash -c``, ``eval``, ``$(...)`` and shell code fed by a heredoc.

Reading config is allowed, and so are the same variables on other commands
(``SKIP=x pre-commit run``, ``GIT_CONFIG_* pre-commit install``).
"""

from __future__ import annotations

import os
import re

from phlegyas.shell_text import Budget
from phlegyas.tier1_selfmod import (
    _ASSIGN_RE,
    _KEYWORDS,
    _MARK,
    _REDIR_OUT,
    _extract_heredocs,
    _strip_prefixes,
    _strip_xargs,
    _substitutions,
    _tokens,
    _Unparseable,
)

_REASON = "Blocked: bypassing git hooks - "

_ESCAPE_VAR_RE = re.compile(r"^(?:SKIP|ALLOW_[A-Z0-9_]+)$")
_OTHER_CONFIG_VARS = frozenset({"GIT_CONFIG_GLOBAL", "HOME", "XDG_CONFIG_HOME"})
_SHELLS = frozenset({"bash", "sh", "zsh", "dash", "ksh"})

# git's global options that take the next word as their value.
_GIT_VALUE_OPTS = frozenset(
    {"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--exec-path", "--super-prefix"}
)
# Subcommands whose --no-verify skips hooks. Abbreviations count: `--no-veri`.
_NO_VERIFY_SUBCOMMANDS = frozenset({"commit", "push", "merge", "rebase", "am"})
_NO_VERIFY_RE = re.compile(r"^--no-veri(?:fy?)?$")
# git commit short options that take a value (attached or next word).
_COMMIT_VALUE_SHORTS = frozenset("mFcCtSu")
_COMMIT_VALUE_LONGS = frozenset(
    {
        "--message",
        "--file",
        "--reuse-message",
        "--reedit-message",
        "--fixup",
        "--squash",
        "--author",
        "--date",
        "--template",
        "--cleanup",
        "--trailer",
        "--pathspec-from-file",
    }
)
_CONFIG_VALUE_OPTS = frozenset(
    {"-f", "--file", "--blob", "--type", "--default", "--comment", "--value", "--url"}
)
_CONFIG_WRITE_FLAGS = frozenset({"--unset", "--unset-all", "--add", "--replace-all"})
_CONFIG_SECTION_FLAGS = frozenset({"--remove-section", "--rename-section"})
_CONFIG_READ_FLAGS = frozenset(
    {"--get", "--get-all", "--get-regexp", "--get-urlmatch", "--get-color", "--get-colorbool"}
)
_CONFIG_SUBCOMMANDS = frozenset(
    {"get", "set", "unset", "list", "edit", "rename-section", "remove-section"}
)


# Text that skips or redirects hooks: alias bodies, and the coarse fallback.
_BYPASS_TEXT_RE = re.compile(
    r"--no-veri|core\.hookspath|\bhooks\.\w|\b(?:SKIP|ALLOW_[A-Z0-9_]+)=", re.IGNORECASE
)
_COMMIT_N_RE = re.compile(r"\bcommit\b[^;&|]*\s-[a-zA-Z]*n[a-zA-Z]*(?:\s|$)")


def _hook_key(key: str) -> bool:
    """A config key that picks or switches off hooks, or pulls in a file that can."""
    k = key.lower()
    return (
        k == "core.hookspath"
        or k.startswith("hooks.")
        or k == "include.path"
        or (k.startswith("includeif.") and k.endswith(".path"))
    )


def _bypass_text(text: str) -> bool:
    return bool(_BYPASS_TEXT_RE.search(text) or _COMMIT_N_RE.search(text))


def _hook_setting(key: str, value: str | None) -> bool:
    """Setting ``key`` (to ``value``) bypasses hooks: a hook key, or a hook-skipping alias."""
    if _hook_key(key):
        return True
    return key.lower().startswith("alias.") and value is not None and _bypass_text(value)


def _hook_section(section: str) -> bool:
    s = section.lower()
    return s in ("core", "hooks") or s.startswith("hooks.")


def check_bash(command: str) -> str | None:
    """A reason when the command bypasses git hooks, else None."""
    if not isinstance(command, str) or "git" not in command.casefold():
        return None
    walker = _Walker(command)
    walker.walk_safely(command, 0)
    return walker.found


class _Walker:
    def __init__(self, text: str) -> None:
        self.text = text
        self.found: str | None = None
        # Variables assigned or exported earlier in the command; a later git may
        # inherit them (an unexported one only if it was already exported: assume so).
        self.vars: dict[str, str] = {}
        self.budget = Budget()

    def deny(self, why: str) -> None:
        if self.found is None:
            self.found = _REASON + why

    def walk_safely(self, text: str, depth: int) -> None:
        try:
            self.walk(text, depth)
        except _Unparseable:
            self.coarse(text)

    def walk(self, text: str, depth: int) -> None:
        if self.found:
            return
        if depth > 4:
            self.coarse(text)  # nested past what we walk: the plain-text check
            return
        try:
            text, bodies = _extract_heredocs(text)
        except _Unparseable:
            bodies = []
        segment: list[str] = []
        tokens = _tokens(text)
        i = 0
        while i < len(tokens):
            kind, tok = tokens[i]
            if kind == "op":
                if tok in _REDIR_OUT | {"<", "<<<", "<&"} and i + 1 < len(tokens):
                    i += 2
                    continue
                self.segment(segment, bodies, depth)
                segment = []
            else:
                segment.append(tok)
                for inner in _substitutions(tok):
                    self.walk_safely(inner, depth + 1)
            i += 1
        self.segment(segment, bodies, depth)

    def segment(self, words: list[str], bodies: list[str], depth: int) -> None:
        heredoc = None
        plain = []
        for w in words:
            if w.startswith(_MARK) and w[len(_MARK) :].isdigit():
                index = int(w[len(_MARK) :])
                heredoc = bodies[index] if index < len(bodies) else None
            else:
                plain.append(w)
        self.command(plain, heredoc, depth)

    def coarse(self, text: str) -> None:
        """Text that doesn't tokenize: deny the plain shapes on one line."""
        for line in re.split(r"[;&|\n]", text):
            if not re.search(r"(?:^|[\s/'\"(])git\s", line, re.IGNORECASE):
                continue
            if _bypass_text(line):
                self.deny("hook bypass on a git command line (unparsed command)")
                return

    def command(self, words: list[str], heredoc: str | None, depth: int) -> None:
        while words and words[0] in _KEYWORDS:
            words = words[1:]
        if not words:
            return
        if words[0] in ("export", "declare", "typeset", "local", "readonly"):
            for w in words[1:]:
                m = _ASSIGN_RE.match(w)
                if m:
                    self.vars[m.group(1)] = self.expand(m.group(2))
                elif not w.startswith("-"):
                    self.vars.setdefault(w, "")
            return
        original = list(words)
        env: dict[str, str] = {}
        while True:
            while words and _ASSIGN_RE.match(words[0]):
                words = words[1:]
            if words and os.path.basename(words[0]) == "env":
                words = words[1:]
                while words and (words[0].startswith("-") or _ASSIGN_RE.match(words[0])):
                    words = words[1:]
                continue
            stripped = _strip_prefixes(words)
            if stripped == words:
                break
            words = stripped
        # Every NAME=VALUE before the head reaches it (`sudo X=1 git`, `env X=1 git`).
        for w in original[: len(original) - len(words)]:
            m = _ASSIGN_RE.match(w)
            if m:
                env[m.group(1)] = self.expand(m.group(2))
        if not words:
            self.vars.update(env)  # `F=--no-verify` alone: a variable for later
            return
        # `$G commit` with G=git; and macOS file systems ignore case (`GIT` runs git).
        head = os.path.basename(self.expand(words[0])).casefold()
        args = words[1:]
        if head == "xargs":
            rest = _strip_xargs(args)
            if rest:
                self.command(rest, None, depth + 1)
            return
        if head == "find":
            for i, a in enumerate(args):
                if a in ("-exec", "-execdir", "-ok", "-okdir"):
                    cmd = []
                    for b in args[i + 1 :]:
                        if b in (";", "+", "\\;"):
                            break
                        cmd.append(b)
                    if cmd:
                        self.command(cmd, None, depth + 1)
            return
        if head in _SHELLS:
            code = _shell_code(args)
            if code is None:
                code = heredoc  # `bash <<EOF`, `sh -s <<EOF`
            if code is not None:
                self.walk_safely(code, depth + 1)
            return
        if head == "eval":
            self.walk_safely(" ".join(args), depth + 1)
            return
        self.simple(head, [self.expand(a) for a in args], {**self.vars, **env})

    def simple(self, head: str, args: list[str], env: dict[str, str]) -> None:
        """One resolved simple command (prefixes stripped, variables expanded)."""
        if head == "git":
            self.git(env, args)

    def expand(self, word: str) -> str:
        def sub(m: re.Match[str]) -> str:
            value = self.vars.get(m.group(1) or m.group(2), m.group(0))
            self.budget.spend(len(value))
            return value

        self.budget.spend(50 + len(word))
        return re.sub(r"\$\{([A-Za-z_]\w*)\}|\$([A-Za-z_]\w*)", sub, word)

    def git(self, env: dict[str, str], args: list[str]) -> None:
        # A whole word that is an unknown variable may be a flag (`git commit $F`).
        unknown = any(re.fullmatch(r"\$\{?[A-Za-z_]\w*\}?", a) for a in args)
        if unknown and _bypass_text(self.text):
            self.deny("git with an unknown variable in a command that names a hook bypass")
            return
        for name in env:
            if _ESCAPE_VAR_RE.match(name):
                self.deny(f"{name}= in front of git")
                return
        for name, value in env.items():
            if name in _OTHER_CONFIG_VARS:
                self.deny(f"{name}= gives git another global config (and hooksPath)")
                return
            if _hook_var(name, value, env):
                self.deny(f"{name} sets a hook config key for git")
                return
        i = 0
        while i < len(args):
            a = args[i]
            if a in ("-c", "--config-env") and i + 1 < len(args):
                key, eq, value = args[i + 1].partition("=")
                if _hook_setting(key, value if eq and a == "-c" else None):
                    self.deny(f"git {a} {args[i + 1]}")
                    return
                i += 2
                continue
            if a.startswith(("--config-env=", "-c")) and len(a) > 2:
                pair = a.split("=", 1)[1] if a.startswith("--") else a[2:]
                key, eq, value = pair.partition("=")
                if _hook_setting(key, value if eq and a.startswith("-c") else None):
                    self.deny(f"git {a}")
                    return
                i += 1
                continue
            if a in _GIT_VALUE_OPTS:
                i += 2
                continue
            if a.startswith("-"):
                i += 1
                continue
            break
        if i >= len(args):
            return
        sub, rest = args[i], args[i + 1 :]
        if sub in _NO_VERIFY_SUBCOMMANDS:
            why = _skips_hooks(sub, rest)
            if why:
                self.deny(f"git {sub} {why}")
        elif sub == "config":
            why = _config_write(rest)
            if why:
                self.deny(f"git config {why}")


def _hook_var(name: str, value: str, env: dict[str, str]) -> bool:
    """GIT_CONFIG_KEY_n / GIT_CONFIG_PARAMETERS setting a hook key or a skipping alias."""
    m = re.match(r"^GIT_CONFIG_KEY_(\d+)$", name)
    if m:
        return _hook_setting(value, env.get(f"GIT_CONFIG_VALUE_{m.group(1)}"))
    if name == "GIT_CONFIG_PARAMETERS":
        return bool(
            re.search(r"core\.hookspath|(?:^|['\s])(?:hooks\.|include)", value, re.IGNORECASE)
            or (re.search(r"alias\.", value, re.IGNORECASE) and _bypass_text(value))
        )
    return False


def _shell_code(args: list[str]) -> str | None:
    for i, a in enumerate(args):
        if re.match(r"^-[a-zA-Z]*c$", a) and not a.startswith("--"):
            return args[i + 1] if i + 1 < len(args) else None
        if not a.startswith(("-", "+")):
            return None
    return None


def _skips_hooks(sub: str, args: list[str]) -> str | None:
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--":
            return None
        if _NO_VERIFY_RE.match(a):
            return a
        if sub == "commit":
            if a in _COMMIT_VALUE_LONGS:
                i += 2
                continue
            if re.match(r"^-[a-zA-Z]", a):
                for j, c in enumerate(a[1:]):
                    if c == "n":
                        return f"{a} (no-verify)"
                    if c in _COMMIT_VALUE_SHORTS:
                        if j == len(a) - 2 and c in "mFcCt":
                            i += 1  # the value is the next word
                        break
        i += 1
    return None


def _config_write(args: list[str]) -> str | None:
    flags: list[str] = []
    positionals: list[str] = []
    i = 0
    while i < len(args):
        a = args[i]
        if a in _CONFIG_VALUE_OPTS:
            i += 2
            continue
        if a.startswith("-"):
            flags.append(a.split("=", 1)[0])
        else:
            positionals.append(a)
        i += 1
    if positionals and positionals[0] in _CONFIG_SUBCOMMANDS:
        action, positionals = positionals[0], positionals[1:]
        if action == "unset" and positionals and _hook_key(positionals[0]):
            return f"unset {positionals[0]}"
        if action == "set" and positionals:
            value = positionals[1] if len(positionals) > 1 else None
            if _hook_setting(positionals[0], value):
                return f"set {positionals[0]}"
        if action in ("remove-section", "rename-section") and positionals:
            if _hook_section(positionals[0]):
                return f"{action} {positionals[0]}"
        return None
    if any(f in _CONFIG_SECTION_FLAGS for f in flags):
        if positionals and _hook_section(positionals[0]):
            return f"removes or renames section {positionals[0]}"
        return None
    if not positionals:
        return None
    if any(f in _CONFIG_READ_FLAGS or f in ("--list", "-l") for f in flags):
        return None
    key = positionals[0]
    value = positionals[1] if len(positionals) > 1 else None
    if any(f in ("--unset", "--unset-all") for f in flags):
        return f"unsets {key}" if _hook_key(key) else None
    if any(f in _CONFIG_WRITE_FLAGS for f in flags) or value is not None:
        return f"sets {key}" if _hook_setting(key, value) else None
    return None
