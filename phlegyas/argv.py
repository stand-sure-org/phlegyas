"""Split a Bash command into the argv each pipeline stage will really run.

Tier 2 approves a command only after this parse: allow-lists are matched against
dequoted argv, never raw text, so quoting (``--""output``, ``.g''it``) can't hide
a word. The parse fails closed: anything it doesn't fully understand returns
None, and the command goes to the next layer.

Accepted shape::

    [cd PATH && | source .venv/bin/activate && ]... PIPELINE [&& PIPELINE]...
    PIPELINE [; PIPELINE]...       (no cd/source prefix)
    PIPELINE = STAGE [| STAGE]...

with optional redirects of stdout/stderr to /dev/null or ``2>&1``. Every stage of every
pipeline is returned in order (DESIGN §19); cd/source may not follow a
pipeline. Refused:
any other operator (``&``, ``||``, ``<``, ``>``, ``(``, ``)``, newline),
command or process substitution, variables, globs, brace expansion, comments,
``~user``, leading ``NAME=value`` assignments, and heads that aren't bare names.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field

# Unquoted, these expand one written word into other words (or other text).
_EXPANSION_CHARS = set("$`{}*?[")
# Inside double quotes, these still expand.
_DQ_EXPANSION_CHARS = set("$`")
# In double quotes a backslash escapes only these; elsewhere it is literal.
_DQ_ESCAPABLE = set('$`"\\')
_OPERATOR_CHARS = set(";&|()<>")
_HEAD_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.+-]*$|^:$")
_ASSIGNMENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*\+?=")
# 0.6.2 allowed only these characters in a cd target; keep it no wider.
_CD_TARGET_RE = re.compile(r"[\w./+-]+")
_VENV_ACTIVATE_RE = re.compile(r"^(?:\./)?\.?venv/bin/activate$")
_DEV_NULL = "/dev/null"
# Heads that change the directory or environment later stages run in.
_DIR_HEADS = frozenset({"cd", "pushd", "popd", "source", "."})


class _Refuse(Exception):
    pass


@dataclass(frozen=True)
class Stage:
    argv: tuple[str, ...]
    pipeline: int = 0  # index of its pipeline in an `&&` / `;` list


@dataclass(frozen=True)
class Parsed:
    cd_targets: tuple[str, ...] = ()
    stages: tuple[Stage, ...] = field(default_factory=tuple)
    # (number of cd prefixes before it, activate script path) per venv source.
    sources: tuple[tuple[int, str], ...] = ()
    pipelines: int = 1


def _read_word(text: str, i: int) -> tuple[str, int]:
    """Read one word starting at ``i``; return its dequoted value and the end."""
    out: list[str] = []
    n = len(text)
    start = i
    while i < n:
        c = text[i]
        if c in " \t" or c in _OPERATOR_CHARS:
            break
        if c.isspace():
            # Bash splits on space and tab only; anything else is suspicious.
            raise _Refuse("unusual whitespace")
        if c == "'":
            end = text.find("'", i + 1)
            if end == -1:
                raise _Refuse("unbalanced quote")
            if "\n" in text[i + 1 : end] or "\r" in text[i + 1 : end]:
                raise _Refuse("newline in quotes")
            out.append(text[i + 1 : end])
            i = end + 1
        elif c == '"':
            i += 1
            while True:
                if i >= n:
                    raise _Refuse("unbalanced quote")
                d = text[i]
                if d == '"':
                    i += 1
                    break
                if d in "\n\r":
                    raise _Refuse("newline in quotes")
                if d in _DQ_EXPANSION_CHARS:
                    raise _Refuse("expansion in double quotes")
                if d == "\\" and i + 1 < n and text[i + 1] in _DQ_ESCAPABLE:
                    out.append(text[i + 1])
                    i += 2
                    continue
                if d == "\\" and i + 1 < n and text[i + 1] == "\n":
                    raise _Refuse("line continuation")
                out.append(d)
                i += 1
        elif c == "\\":
            if i + 1 >= n or text[i + 1] in "\n\r":
                raise _Refuse("line continuation")
            out.append(text[i + 1])
            i += 2
        elif c in _EXPANSION_CHARS:
            raise _Refuse("expansion")
        elif c == "#" and i == start:
            raise _Refuse("comment")
        elif c == "~" and i == start:
            nxt = text[i + 1] if i + 1 < n else " "
            if not (nxt == "/" or nxt.isspace() or nxt in _OPERATOR_CHARS):
                raise _Refuse("~user")
            out.append(os.path.expanduser("~"))
            i += 1
        else:
            out.append(c)
            i += 1
    return "".join(out), i


def _tokens(text: str) -> list[tuple[str, str]]:
    """("w", word) and ("op", operator) tokens; /dev/null redirects dropped."""
    tokens: list[tuple[str, str]] = []
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if c in " \t":
            i += 1
            continue
        if c in "\n\r":
            raise _Refuse("newline")
        # Redirects: [12]>/dev/null, [12]>&[12], &>/dev/null. Nothing else.
        m = re.match(r"(?:[12]?|&)>(?:&[12](?=[\s|;]|$)|\s*/dev/null(?=[\s|;]|$))", text[i:])
        if m and (i == 0 or text[i - 1] in " \t"):
            i += m.end()
            continue
        if c in _OPERATOR_CHARS:
            if text.startswith("&&", i):
                tokens.append(("op", "&&"))
                i += 2
            elif c == "|" and not text.startswith("||", i):
                tokens.append(("op", "|"))
                i += 1
            elif c == ";":
                tokens.append(("op", ";"))
                i += 1
            else:
                raise _Refuse(f"operator {c!r}")
            continue
        word, end = _read_word(text, i)
        if end <= i:
            raise _Refuse("no progress")  # never loop on input we don't understand
        i = end
        tokens.append(("w", word))
    return tokens


def _split(tokens: list[tuple[str, str]], op: str) -> list[list[tuple[str, str]]]:
    parts: list[list[tuple[str, str]]] = [[]]
    for tok in tokens:
        if tok == ("op", op):
            parts.append([])
        else:
            parts[-1].append(tok)
    return parts


def _words(part: list[tuple[str, str]]) -> list[str]:
    if not part or any(kind != "w" for kind, _ in part):
        raise _Refuse("empty or mixed segment")
    return [w for _, w in part]


def parse(command: str) -> Parsed | None:
    """The command's cd prefixes and pipeline stages, or None if it isn't plain."""
    if not isinstance(command, str) or "\x00" in command:
        return None
    try:
        tokens = _tokens(command.strip())
        has_semicolon = ("op", ";") in tokens
        # `;` runs the next part even if a cd failed: only without prefixes.
        segments = _split([("op", "&&") if t == ("op", ";") else t for t in tokens], "&&")
        cd_targets: list[str] = []
        sources: list[tuple[int, str]] = []
        n_prefix = 0
        for seg in segments[:-1]:
            if not seg or seg[0][0] != "w" or seg[0][1] not in _DIR_HEADS:
                break  # the first pipeline; cd/source may not follow it
            if has_semicolon:
                raise _Refuse("; after a cd/source prefix")
            words = _words(seg)
            n_prefix += 1
            if (
                len(words) == 2
                and words[0] == "cd"
                and _CD_TARGET_RE.fullmatch(words[1])
                and not words[1].startswith("-")
                # bash cd is logical (link/.. is lexical); realpath is physical.
                and ".." not in words[1].split("/")
            ):
                cd_targets.append(words[1])
            elif (
                len(words) == 2
                and words[0] in ("source", ".")
                and _VENV_ACTIVATE_RE.match(words[1])
            ):
                sources.append((len(cd_targets), words[1]))
            else:
                raise _Refuse("only cd/venv prefixes may precede &&")
        stages = []
        pipelines = segments[n_prefix:]
        for index, seg in enumerate(pipelines):
            for part in _split(seg, "|"):
                argv = _words(part)
                head = argv[0]
                if _ASSIGNMENT_RE.match(head) or not _HEAD_RE.match(head):
                    raise _Refuse("head is not a bare command name")
                if len(pipelines) > 1 and head in _DIR_HEADS:
                    # In a list, a later cd/source would move or change what
                    # runs after it; only leading prefixes are understood.
                    raise _Refuse("cd/source inside a list")
                stages.append(Stage(tuple(argv), index))
    except _Refuse:
        return None
    return Parsed(tuple(cd_targets), tuple(stages), tuple(sources), len(pipelines))


def effective_cwd(cwd: str | None, cd_targets: tuple[str, ...]) -> str | None:
    """The directory the stages run in, after the ``cd`` prefixes; None if unknown."""
    for target in cd_targets:
        if os.path.isabs(target):
            cwd = target
        elif cwd is None:
            return None
        else:
            cwd = os.path.join(cwd, target)
    if cwd is None:
        return None
    try:
        return os.path.realpath(cwd)
    except (OSError, ValueError):
        return None
