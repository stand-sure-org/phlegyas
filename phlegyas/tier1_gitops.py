"""Tier 1: checks that need a command's real argv, not a regex over its text.

- ``check_git``: force pushes and ``git clean`` that deletes, wherever the flag sits
  (``git -C r push x --force``, ``-uf``, ``+branch``, ``clean -xdf``), including inside
  ``bash -c``, ``$(...)`` and through variables set earlier in the command.
- ``only_reads_locally`` and ``strip_markdown_notes``: the environment-name rules
  (``production``, ``prod-``) guess from a word. These say when that word can't be
  reaching an environment. They apply to those rules only.
"""

from __future__ import annotations

import re

from phlegyas.shell_text import _EXECUTOR_RE
from phlegyas.tier1_githooks import _GIT_VALUE_OPTS, _Walker

_REASON = "Blocked: Dangerous git operation detected - "
_PUSH_VALUE_OPTS = frozenset({"-o", "--push-option", "--repo", "--receive-pack", "--exec"})


def _short_flags(arg: str, value_flags: str) -> str:
    """The letters of a short-option cluster, up to one that takes a value."""
    if not re.match(r"^-[a-zA-Z]", arg):
        return ""
    return re.split(f"[{value_flags}]", arg[1:], maxsplit=1)[0]


def _forced_push(args: list[str]) -> str | None:
    skip = False
    for a in args:
        if skip:
            skip = False
        elif a in _PUSH_VALUE_OPTS:
            skip = True
        elif a.startswith("--force") or a == "--mirror" or "f" in _short_flags(a, "o"):
            return f"force push ({a})"
        elif a.startswith("+"):
            return f"force push (+refspec {a})"
    return None


def _deleting_clean(args: list[str]) -> str | None:
    letters = "".join(_short_flags(a, "e") for a in args)
    if "n" in letters or "--dry-run" in args:
        return None
    if ("f" in letters or "--force" in args) and set(letters) & set("dxX"):
        return "git clean deletes untracked files (preview with git clean -n)"
    return None


class _GitWalker(_Walker):
    def git(self, env: dict[str, str], args: list[str]) -> None:
        i = 0
        while i < len(args) and args[i].startswith("-"):
            i += 2 if args[i] in _GIT_VALUE_OPTS else 1
        if i >= len(args):
            return
        check = {"push": _forced_push, "clean": _deleting_clean}.get(args[i])
        why = check(args[i + 1 :]) if check else None
        if why and self.found is None:
            self.found = _REASON + why

    def coarse(self, text: str) -> None:
        """Unparseable text is left to the regex rules."""


def check_git(command: str) -> str | None:
    if "git" not in command.lower():
        return None
    walker = _GitWalker(command)
    walker.walk_safely(command, 0)
    return walker.found


# Commands that only read local files or print. Nothing here runs another program.
_LOCAL_READERS = frozenset(
    {
        "cd", "ls", "cat", "head", "tail", "wc", "du", "df", "stat", "file", "pwd", "echo",
        "printf", "grep", "egrep", "fgrep", "sort", "uniq", "cut", "tr", "basename", "dirname",
        "realpath", "readlink", "date", "test", "[", "true", "false", "sleep", "diff", "cmp",
        "for", "done",
    }
)  # fmt: skip
# A redirect into a file, other than /dev/null or another descriptor.
_WRITES_RE = re.compile(r">(?!\s*(?:/dev/null(?![\w/.-])|&\d|>))")


class _HeadWalker(_Walker):
    only_readers = True

    def simple(self, head: str, args: list[str], env: dict[str, str]) -> None:
        # sort can write a file (-o) or run a program (--compress-program).
        sort_acts = head == "sort" and any(re.match(r"-\w*o|--[co]", a) for a in args)
        if head not in _LOCAL_READERS or "PATH" in env or sort_acts:
            self.only_readers = False

    def coarse(self, text: str) -> None:
        self.only_readers = False


def only_reads_locally(command: str) -> bool:
    """True if every program the command runs is a known local reader."""
    if "()" in command or _WRITES_RE.search(command) or _EXECUTOR_RE.search(command):
        return False
    walker = _HeadWalker(command)
    walker.walk_safely(command, 0)
    return walker.only_readers


# `cat >> notes.md <<'EOF' … EOF`. The delimiter must be quoted: an unquoted
# heredoc runs the substitutions in its body.
_MD_NOTE_RE = re.compile(
    r"(?P<open>\bcat\s*>>?\s*(?P<path>[\w./~-]+\.md)\s*<<\s*(?P<q>['\"])(?P<tag>\w+)(?P=q)[ \t]*\n)"
    r"(?P<body>.*?)(?P<close>^(?P=tag)$)",
    re.DOTALL | re.MULTILINE,
)


def strip_markdown_notes(command: str) -> str:
    """Drop the text of notes written to a Markdown file the command doesn't name again."""

    def blank(m: re.Match[str]) -> str:
        name = m.group("path").rsplit("/", 1)[-1]
        rest = command[: m.start()] + command[m.end() :]
        return m.group(0) if name in rest else m.group("open") + m.group("close")

    return _MD_NOTE_RE.sub(blank, command)
