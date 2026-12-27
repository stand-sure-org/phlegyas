"""Commands an agy allowlist entry would let through but phlegyas denies.

agy matches ``command(awk)`` and ``command(sort)`` by prefix, and in a
pipeline only the first command has to be allow-listed. An allowlist written
for "read and filter" can therefore still run an awk program that starts a
shell or writes a file, or a ``sort -o`` that overwrites one. This module
finds those invocations; ``agy_guard`` turns a match into ``deny``.

The checks are deliberately one-sided: a false match denies a read-only
command (the agent rephrases it), never the reverse. Stdlib only.
"""

from __future__ import annotations

import fnmatch
import os
import re
import shlex

AWKS = frozenset({"awk", "gawk", "mawk", "nawk", "busybox-awk"})
SORTS = frozenset({"sort", "gsort"})
# Commands that run their arguments as another command.
WRAPPERS = frozenset(
    {
        "xargs",
        "env",
        "find",
        "nice",
        "nohup",
        "time",
        "timeout",
        "gtimeout",
        "command",
        "exec",
        "stdbuf",
        "sudo",
        "doas",
        "caffeinate",
        "arch",
        "builtin",
    }
)
# Commands whose arguments are themselves shell code.
SHELLS = frozenset({"sh", "bash", "zsh", "dash", "ksh", "fish", "eval"})

_OPERATOR_CHARS = set("();<>|&")
_ASSIGNMENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_MENTIONS = re.compile(r"(?<![\w.-])(?:[gmn]?awk|g?sort)(?![\w.-])")
_MAX_DEPTH = 4
# A command name holding any of these is only known after the shell expands
# it ($'\x61wk', ${X:-awk}, $A, `...`, {awk,x}, aw?).
_EXPANDS = set("$`{}*?[")
# Words that may precede a command without being it.
_KEYWORDS = frozenset({"!", "if", "then", "else", "elif", "do", "while", "until", "coproc", "{"})
# Test builtins and group closers: not commands the shell computes.
_NOT_HIDDEN = frozenset({"[", "[[", "]]", "{", "}"})
_NAMES_AWK = re.compile(r"awk", re.IGNORECASE)
_NAMES_SORT = re.compile(r"sort", re.IGNORECASE)

# Inside an awk program: run a command, read from one, or write a file.
_AWK_PROGRAM = (
    re.compile(r"\bsystem\s*\("),
    re.compile(r"\bgetline\b"),
    re.compile(r"(?<!\|)\|(?!\|)"),  # print | "cmd", "cmd" | getline, |& ; not ||
    re.compile(r"\bprintf?\b[^;{}\n]*>"),  # print > "file", print >> "file"
    re.compile(r"@\s*(?:load|include)\b"),  # gawk extensions and includes
    re.compile(r"@\s*\w+\s*\("),  # gawk indirect call: f = "system"; @f(...)
)
# awk options that load program text or code from elsewhere.
_AWK_OPTIONS = ("-f", "-i", "-E", "-l", "--file", "--include", "--exec", "--load")
# sort short options that take an argument: stop scanning a cluster at these.
_SORT_ARG_OPTS = set("kKtTSy")


def _tokens(command: str) -> list[str] | None:
    lexer = shlex.shlex(command, posix=True, punctuation_chars=True)
    lexer.whitespace_split = True
    lexer.commenters = ""  # shlex starts a comment mid-word, a shell doesn't
    try:
        return list(lexer)
    except ValueError:  # unbalanced quotes
        return None


def _segments(tokens: list[str]) -> list[list[str]]:
    segments: list[list[str]] = [[]]
    for token in tokens:
        if token and set(token) <= _OPERATOR_CHARS:
            segments.append([])
        else:
            segments[-1].append(token)
    return [s for s in segments if s]


def _name(token: str) -> str:
    return os.path.basename(token)


def _command_words(segment: list[str]) -> list[str]:
    """The segment from its command name on: assignments and keywords dropped."""
    words = segment
    while words and (_ASSIGNMENT.match(words[0]) or words[0] in _KEYWORDS):
        words = words[1:]
    return words


def _invoked(segment: list[str]) -> list[tuple[str, list[str]]]:
    """(command name, its arguments) for each command this segment runs."""
    words = _command_words(segment)
    if not words:
        return []
    found = [(_name(words[0]), words[1:])]
    if _name(words[0]) in WRAPPERS:
        # Any later word could be the wrapped command.
        found += [(_name(w), words[i + 1 :]) for i, w in enumerate(words[1:], start=1)]
    return found


def _hidden_violation(segments: list[list[str]]) -> str | None:
    """A segment whose command name the shell computes, run like awk or sort.

    Only that command's own arguments count. Code execution (an awk program
    that shells out, sort --compress-program) always does; the other awk and
    sort rules apply only when the name's text mentions awk or sort, so
    `$KUBECTL get pods -o json` is left to agy."""
    for n, segment in enumerate(segments):
        words = _command_words(segment)
        if not words or words[0] in _NOT_HIDDEN or not set(words[0]) & _EXPANDS:
            continue
        head, args = words[0], words[1:]
        name_text = head
        if head in ("$", "`"):  # $(...) or `...` as the name: what follows it
            args = [w for s in segments[n + 1 :] for w in s]
            name_text = " ".join(segments[n + 1]) if n + 1 < len(segments) else head
        elif "`" in head and head.count("`") == 1:
            # `echo awk` -f x: the name runs to the word that closes it.
            for k, w in enumerate(args):
                if "`" in w:
                    name_text = " ".join([head, *args[: k + 1]])
                    args = args[k + 1 :]
                    break
        if any(p.search(a) for a in args for p in _AWK_PROGRAM):
            return "awk"
        if any(a.startswith("--compress-program") for a in args):
            return "sort"
        glob_only = not set(head) & set("$`{}")
        name = os.path.basename(head)
        maybe_awk = _NAMES_AWK.search(name_text) or (
            glob_only and any(fnmatch.fnmatchcase(a, name) for a in AWKS)
        )
        maybe_sort = _NAMES_SORT.search(name_text) or (
            glob_only and any(fnmatch.fnmatchcase(s, name) for s in SORTS)
        )
        if maybe_awk and _awk_problem(args):
            return "awk"
        if maybe_sort and _sort_problem(args):
            return "sort"
    return None


def _awk_problem(args: list[str]) -> bool:
    for arg in args:
        if arg.startswith(_AWK_OPTIONS) and not arg.startswith("-F"):
            return True
        if any(p.search(arg) for p in _AWK_PROGRAM):
            return True
    return False


def _sort_problem(args: list[str]) -> bool:
    for arg in args:
        if arg.startswith(("--output", "--compress-program")):
            return True
        if arg.startswith("-") and not arg.startswith("--"):
            for ch in arg[1:]:
                if ch == "o":
                    return True
                if ch in _SORT_ARG_OPTS:
                    break
    return False


def writer_violation(command: str, _depth: int = 0) -> str | None:
    """``"awk"`` or ``"sort"`` if the command runs one in a dangerous way, else None."""
    if _depth > _MAX_DEPTH:
        return "awk" if "awk" in command else "sort" if "sort" in command else None
    tokens = _tokens(command)
    if tokens is None or "$'" in command:
        # Can't tell what runs (or shlex may split it wrongly: `$'` is quoted by
        # other rules); refuse anything that mentions awk or sort.
        match = _MENTIONS.search(command)
        if match:
            return "awk" if "awk" in match.group(0) else "sort"
    if tokens is None:
        return None

    segments = _segments(tokens)
    hidden = _hidden_violation(segments)
    if hidden:
        return hidden
    for segment in segments:
        for name, args in _invoked(segment):
            if name in AWKS and _awk_problem(args):
                return "awk"
            if name in SORTS and _sort_problem(args):
                return "sort"
            if name in SHELLS:
                for arg in args:
                    if not arg.startswith("-"):
                        nested = writer_violation(arg, _depth + 1)
                        if nested:
                            return nested
        for token in segment:
            # Command substitution left inside a word: $(...) or `...`.
            if "`" in token or "$(" in token:
                inner = token.replace("`", " ; ").replace("$(", " ; ")
                nested = writer_violation(inner, _depth + 1)
                if nested:
                    return nested
    return None
