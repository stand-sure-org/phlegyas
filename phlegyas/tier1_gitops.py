"""Tier 1: checks that need a command's real argv, not a regex over its text.

- ``check_git``: force pushes and ``git clean`` that deletes, wherever the flag sits
  (``git -C r push x --force``, ``-uf``, ``+branch``, ``clean -xdf``), including inside
  ``bash -c``, ``$(...)`` and through variables set earlier in the command.
- ``stays_local`` and ``strip_markdown_notes``: the environment-name rules
  (``production``, ``prod-``) guess from a word. These say when that word can't be
  reaching an environment. They apply to those rules only.
"""

from __future__ import annotations

import os
import re

from phlegyas.shell_text import _EXECUTOR_RE
from phlegyas.tier1_githooks import _ASSIGN_RE, _GIT_VALUE_OPTS, _KEYWORDS, _Walker
from phlegyas.tier2_safe import text_names_secret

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
    if "f" in letters or "--force" in args:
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
        "printf", "grep", "egrep", "fgrep", "sort", "cut", "tr", "basename", "dirname",
        "realpath", "readlink", "date", "test", "[", "true", "false", "sleep", "diff", "cmp",
        "for", "done",
    }
)  # fmt: skip
# A redirect into a file, other than /dev/null or another descriptor.
_WRITES_RE = re.compile(r">(?!\s*(?:/dev/null(?![\w/.-])|&\d|>))")


# A redirect to /dev/null or another descriptor, as written in the command.
_HARMLESS_REDIRECT_RE = re.compile(r"(?:(?<=\s)\d)?(?:>>?\s*/dev/null|>&\d)(?![\w/.-])")

# Local copies. Paths are checked for any "prod", which is wider than the name
# rules: those don't see a bare /mnt/prod/.
_COPIERS = frozenset({"cp", "mkdir"})
_CP_FLAGS_RE = re.compile(r"^-[Rrpanvfi]+$")
_MKDIR_FLAGS_RE = re.compile(r"^-(?:[pv]+m?|m)$")
_HOME_OR_ROOT_RE = re.compile(r"^(?:~|.*/(?:users|home)/+[^/]+|/+root|)/*$", re.IGNORECASE)
_TARGET_ROOT_RE = re.compile(
    r"^(?:~|/(?:users|home|volumes)/+[^/]+|(?:/private)?/(?:tmp|var/folders))/", re.IGNORECASE
)
_SYSTEM_FOLDERS = frozenset(
    {"applications", "bin", "etc", "library", "opt", "sbin", "system", "usr"}
)
_MODE_RE = re.compile(r"^(?:[0-7]{3,4}|[ugoa]*[-+=][rwxXst]*(?:,[ugoa]*[-+=][rwxXst]*)*)$")
_SETTERS = frozenset({"export", "declare", "typeset", "local", "readonly", "for"})
_SETTINGS_RE = re.compile(r"kube|(?:^|/)\.env", re.IGNORECASE)
# Backticks and <(...) are words of the copy that the walker splits off, and a
# quoted ~ is a folder of that name in the current directory.
_HIDES_COPY_TARGET_RE = re.compile(r"`|<\(|['\"\\]~")


def drop_harmless_redirects(command: str) -> str:
    """The command without ``2>&1``, ``>/dev/null`` and the like.

    Apply it to the command as written. Once words are dequoted, ``2>&1`` and an
    operand ``2`` before a redirect look the same.
    """
    return _HARMLESS_REDIRECT_RE.sub(" ", command)


def _plain_target(path: str) -> bool:
    """A spelled-out path in a home folder, a temp folder or a mounted volume.

    Not in a dot-directory, a folder the system or a shell runs files from, or
    prod. A symlink already at the path can't be seen from the text.
    """
    parts = path.lower().split("/")
    return (
        _TARGET_ROOT_RE.match(path) is not None
        and not re.search(r"[*?\[\]{}\\]", path)
        and not any(part.startswith(".") or part in _SYSTEM_FOLDERS for part in parts)
        and "prod" not in path.lower()
    )


def _is_local_copy(head: str, args: list[str]) -> bool:
    """True for a cp or mkdir that can only write to plain local targets.

    Options must come first: macOS cp takes a later one as the destination.
    """
    flags_re = _CP_FLAGS_RE if head == "cp" else _MKDIR_FLAGS_RE
    i = 0
    while i < len(args) and args[i].startswith("-"):
        if not flags_re.match(args[i]):
            return False
        if head == "mkdir" and args[i].endswith("m"):
            i += 1
            if i >= len(args) or not _MODE_RE.match(args[i]):
                return False
        i += 1
    paths = args[i:]
    # `#` starts a comment, so the words after it are not operands.
    if any(p.startswith(("-", "#")) for p in paths):
        return False
    if head == "mkdir":
        return bool(paths) and all(_plain_target(p) for p in paths)
    if len(paths) < 2 or not _plain_target(paths[-1]):
        return False
    # Copying a folder's contents into a home folder or / can bring dotfiles.
    if _HOME_OR_ROOT_RE.search(paths[-1]):
        return False
    return not any(
        "{" in s
        or s.rstrip("/").rsplit("/", 1)[-1].startswith(".")
        or _SETTINGS_RE.search(s)
        or text_names_secret(s)
        for s in paths[:-1]
    )


class _LocalWalker(_Walker):
    """Checks that every program only reads local files or copies them locally."""

    stays_local = True
    copies = False
    sets_variables = False

    def command(self, words: list[str], heredoc: str | None, depth: int) -> None:
        while words and words[0] in _KEYWORDS:
            words = words[1:]
        if words:
            head = words[0]
            if _ASSIGN_RE.match(head) or head in _SETTERS or words[:2] == ["printf", "-v"]:
                self.sets_variables = True
            if head not in _LOCAL_READERS and any(
                os.path.basename(w).casefold() in _COPIERS for w in words
            ):
                self.copies = True
                # A wrapper, a path or `X=1` in front can change what runs, and
                # which value a variable holds by then isn't worth guessing.
                if head not in _COPIERS or any("$" in w for w in words):
                    self.stays_local = False
        super().command(words, heredoc, depth)

    def simple(self, head: str, args: list[str], env: dict[str, str]) -> None:
        if head in _COPIERS:
            local = _is_local_copy(head, args) and not _HIDES_COPY_TARGET_RE.search(self.text)
        else:
            # sort can write a file (-o) or run a program (--compress-program).
            sort_acts = head == "sort" and any(re.match(r"-\w*o|--[co]", a) for a in args)
            local = head in _LOCAL_READERS and not sort_acts
        if not local or "PATH" in env:
            self.stays_local = False

    def coarse(self, text: str) -> None:
        self.stays_local = False


def stays_local(command: str) -> bool:
    """True if every program only reads local files, or copies to a plain local path."""
    if "()" in command or _WRITES_RE.search(command) or _EXECUTOR_RE.search(command):
        return False
    walker = _LocalWalker(command)
    walker.walk_safely(command, 0)
    # Any variable could be HOME, which moves a copy to ~/.
    return walker.stays_local and not (walker.copies and walker.sets_variables)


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
