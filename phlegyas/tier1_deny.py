"""Tier 1: private deny rules from a root-owned file.

Rules that shouldn't ship in the public code (a private tool's dangerous
subcommand, say) live in ``/Library/Application Support/Phlegyas/deny-patterns.json``.
A deny list only tightens, so it applies whoever owns the file; an unprotected
file (not root's, writable by others, a symlink or hard link) is still used,
and ``notes`` says so, because an agent could then delete a rule.

Schema (version 1)::

    {
      "version": 1,
      "deny": [
        {
          "command": ["mytool", "hooks", "install-global"],
          "unless_flags": ["--print-commands", "--dry-run"],
          "reason": "installing global git hooks needs a human"
        }
      ]
    }

A rule matches a simple command whose head (basename) is ``command[0]`` and
whose non-option words contain ``command[1:]`` as a contiguous run, unless an
argument is one of ``unless_flags`` (or ``flag=value``). Commands are found the
way the git hook rules find git: through prefixes (sudo, env, cd ... &&),
pipes, ``bash -c``, ``eval``, ``$(...)``, heredoc-fed shells and variables.
"""

from __future__ import annotations

import json
import logging
import os
import re
import sys
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path

from phlegyas.tier1_githooks import _Walker

logger = logging.getLogger(__name__)
_warned: set[str] = set()  # notes already logged by this process

DEFAULT_DENY_PATTERNS_PATH = Path("/Library/Application Support/Phlegyas/deny-patterns.json")
DENY_PATTERNS_PATH = DEFAULT_DENY_PATTERNS_PATH  # read at call time; tests repoint it

_REASON = "Blocked: private deny rule - "


@dataclass(frozen=True)
class Rule:
    command: tuple[str, ...]
    unless_flags: tuple[str, ...] = ()
    reason: str = ""

    def matches(self, head: str, args: list[str]) -> bool:
        if head != self.command[0].casefold():
            return False
        for a in args:
            if a == "--":
                break  # after --, a flag-looking word is an operand
            if any(a == f or a.startswith(f + "=") for f in self.unless_flags):
                return False
        want = list(self.command[1:])
        if not want:
            return True
        words = [a for a in args if not a.startswith("-")]
        return any(words[i : i + len(want)] == want for i in range(len(words) - len(want) + 1))


@dataclass
class Rules:
    """``state``: ok, missing (no file: no private rules), invalid (no rules; the
    guard asks on every call) or fallback (the root-owned previous file's rules)."""

    rules: list[Rule] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    state: str = "missing"
    error: str | None = None


_TOP_KEYS = {"version", "deny"}
_RULE_KEYS = {"command", "unless_flags", "reason"}


def _words(value: object, name: str, allow_empty: bool = False) -> tuple[str, ...]:
    if not isinstance(value, list) or (not value and not allow_empty):
        raise ValueError(f"{name} must be a {'' if allow_empty else 'non-empty '}list of words")
    for w in value:
        if not isinstance(w, str) or not w.strip():
            raise ValueError(f"{name} must hold only non-empty strings, not {w!r}")
    return tuple(value)


def _unknown(keys: object, known: set[str], where: str) -> None:
    extra = sorted(
        k for k in keys if not (isinstance(k, str) and k.startswith("_")) and k not in known
    )
    if extra:
        raise ValueError(f"{where}: unknown key(s) {', '.join(map(str, extra))}")


def parse(raw: bytes) -> list[Rule]:
    """Strictly parse a deny-patterns document; ValueError names the first problem.

    Strict on purpose: a typo must not silently drop a rule. Keys starting with
    ``_`` are comments.
    """
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"not valid JSON: {exc}") from None
    if not isinstance(data, dict):
        raise ValueError("the top level must be an object")
    if data.get("version") != 1:
        raise ValueError(f"version must be 1, not {data.get('version')!r}")
    _unknown(data, _TOP_KEYS, "top level")
    entries = data.get("deny")
    if not isinstance(entries, list):
        raise ValueError("deny must be a list")
    rules = []
    for i, entry in enumerate(entries):
        where = f"deny[{i}]"
        if not isinstance(entry, dict):
            raise ValueError(f"{where} must be an object")
        _unknown(entry, _RULE_KEYS, where)
        command = _words(entry.get("command"), f"{where}.command")
        unless = ()
        if "unless_flags" in entry:
            unless = _words(entry["unless_flags"], f"{where}.unless_flags", allow_empty=True)
        reason = entry.get("reason", "")
        if not isinstance(reason, str):
            raise ValueError(f"{where}.reason must be a string")
        if not reason.strip():
            reason = f"`{' '.join(command)}` is denied by local policy"
        rules.append(Rule(command, unless, reason))
    return rules


def _load_one(path: Path) -> tuple[list[Rule], str | None] | None:
    """(rules, protection problem) or None when absent; ValueError when unusable."""
    from phlegyas.tier2_safe import SafePatternStore  # the hardened root-owned reader

    if not os.path.lexists(path):
        return None
    try:
        read = SafePatternStore._read(path)
    except Exception as exc:  # noqa: BLE001 - a broken file must not break Tier 1
        raise ValueError(f"unreadable: {exc}") from None
    if read is None:
        # It exists, but the hardened reader refused it: unreadable (say, mode 600),
        # not a regular file, or too big. Never "missing": the rules must not lapse.
        raise ValueError("exists but can't be read as a small regular file")
    raw, problem = read
    return parse(raw), problem


def previous_path(path: Path) -> Path:
    """Where install-deny-patterns.sh keeps the last good file."""
    return path.with_name(path.stem + ".prev" + path.suffix)


def load_rules(path: Path | None = None) -> Rules:
    """The rules in the deny-patterns file, or the previous file's if it is broken."""
    path = Path(DENY_PATTERNS_PATH if path is None else path)
    try:
        loaded = _load_one(path)
    except ValueError as exc:
        return _fallback(path, str(exc))
    if loaded is None:
        return Rules(state="missing")
    rules, problem = loaded
    out = Rules(rules=rules, state="ok")
    if problem and rules:
        out.notes.append(
            f"deny_patterns_unprotected: {problem}; its rules apply, but an agent may edit them"
        )
    return out


def _fallback(path: Path, error: str) -> Rules:
    prev = previous_path(path)
    try:
        loaded = _load_one(prev)
    except ValueError:
        loaded = None
    if loaded is not None and loaded[1] is None:  # only a root-owned previous file
        return Rules(
            rules=loaded[0],
            state="fallback",
            error=error,
            notes=[f"deny_patterns_fallback: {path}: {error}; using {prev.name} until it is fixed"],
        )
    return Rules(
        state="invalid",
        error=error,
        notes=[f"deny_patterns_invalid: {path}: {error}; no good {prev.name}, so every call asks"],
    )


def warn_once(notes: list[str]) -> None:
    for note in notes:
        if note not in _warned:  # once per process, not once per command
            _warned.add(note)
            logger.warning(note)


def check_bash(command: str) -> str | None:
    """A reason when a private rule denies the command, else None."""
    if not isinstance(command, str) or not command.strip():
        return None
    rules = load_rules()
    folded = command.casefold()
    if not any(rule.command[0].casefold() in folded for rule in rules.rules):
        return None  # no rule's head appears anywhere: nothing to walk
    warn_once(rules.notes)
    walker = _DenyWalker(command, rules.rules)
    walker.walk_safely(command, 0)
    return walker.found


class _DenyWalker(_Walker):
    def __init__(self, text: str, rules: list[Rule]) -> None:
        super().__init__(text)
        self.rules = rules

    def simple(self, head: str, args: list[str], env: dict[str, str]) -> None:
        for rule in self.rules:
            if rule.matches(head, args):
                self.found = self.found or _REASON + rule.reason
                return

    def coarse(self, text: str) -> None:
        """Untokenizable text: deny when a rule's words appear in order on one line."""
        for line in re.split(r"[;&|\n]", text):
            for rule in self.rules:
                pattern = r"(?:^|[\s/'\"(])" + r"\s+(?:\S+\s+)*?".join(map(re.escape, rule.command))
                if re.search(pattern + r"(?:[\s'\")]|$)", line, re.IGNORECASE):
                    before = re.split(r"\s--(?:\s|$)", line)[0]
                    # Whole words, as in Rule.matches: `--dry-run` must not exempt
                    # `--no-dry-run`, nor `-h` exempt `--host`. Quotes may wrap a word.
                    if not any(
                        re.search(r"(?:^|[\s'\"])" + re.escape(f) + r"(?=[=\s'\")]|$)", before)
                        for f in rule.unless_flags
                    ):
                        self.found = self.found or _REASON + rule.reason
                        return


def run(argv: Sequence[str] | None = None) -> int:
    """``python -m phlegyas.tier1_deny --check FILE|-``: 0 if valid, 1 if not."""
    args = list(sys.argv[1:] if argv is None else argv)
    if len(args) != 2 or args[0] != "--check":
        sys.stderr.write("usage: python -m phlegyas.tier1_deny --check FILE|-\n")
        return 64
    try:
        raw = sys.stdin.buffer.read() if args[1] == "-" else Path(args[1]).read_bytes()
        from phlegyas.tier2_safe import MAX_SAFE_PATTERNS_BYTES

        if len(raw) > MAX_SAFE_PATTERNS_BYTES:  # the guard would refuse to read it
            raise ValueError(f"bigger than {MAX_SAFE_PATTERNS_BYTES} bytes")
        rules = parse(raw)
    except (OSError, ValueError) as exc:
        sys.stderr.write(f"invalid deny-patterns file {args[1]}: {exc}\n")
        return 1
    print(f"ok: {len(rules)} rule{'' if len(rules) == 1 else 's'}")
    return 0


if __name__ == "__main__":
    sys.exit(run())
