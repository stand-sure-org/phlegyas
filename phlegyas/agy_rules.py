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


def _invoked(segment: list[str]) -> list[tuple[str, list[str]]]:
    """(command name, its arguments) for each command this segment runs."""
    words = segment
    while words and _ASSIGNMENT.match(words[0]):
        words = words[1:]
    if not words:
        return []
    found = [(_name(words[0]), words[1:])]
    if _name(words[0]) in WRAPPERS:
        # Any later word could be the wrapped command.
        found += [(_name(w), words[i + 1 :]) for i, w in enumerate(words[1:], start=1)]
    return found


def _head(segment: list[str]) -> str | None:
    words = segment
    while words and _ASSIGNMENT.match(words[0]):
        words = words[1:]
    return words[0] if words else None


def _hidden_head(segments: list[list[str]]) -> bool:
    """Some segment runs a command whose name the shell computes."""
    for segment in segments:
        head = _head(segment)
        if head is not None and (set(head) & _EXPANDS):
            return True
    return False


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
    if tokens is None:
        # Can't tell what runs; refuse anything that mentions awk or sort.
        match = _MENTIONS.search(command)
        return ("awk" if "awk" in match.group(0) else "sort") if match else None

    segments = _segments(tokens)
    if _hidden_head(segments):
        # The name may be awk or sort: hold every word to both sets of rules.
        words = [w for s in segments for w in s]
        if _awk_problem(words):
            return "awk"
        if _sort_problem(words):
            return "sort"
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
