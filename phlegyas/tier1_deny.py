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
import re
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
    rules: list[Rule] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


def _words(value: object) -> tuple[str, ...] | None:
    if not isinstance(value, list) or not value:
        return None
    if not all(isinstance(w, str) and w.strip() for w in value):
        return None
    return tuple(value)


def load_rules(path: Path | None = None) -> Rules:
    """The rules in the deny-patterns file; empty when absent or malformed."""
    from phlegyas.tier2_safe import SafePatternStore  # the hardened root-owned reader

    path = DENY_PATTERNS_PATH if path is None else path
    out = Rules()
    try:
        read = SafePatternStore._read(Path(path))
    except Exception as exc:  # noqa: BLE001 - a broken file must not break Tier 1
        logger.warning(f"Ignoring deny-patterns file at {path}: {exc}")
        return out
    if read is None:
        return out
    raw, problem = read
    try:
        data = json.loads(raw.decode("utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        logger.warning(f"Could not read deny-patterns file at {path}: {exc}")
        return out
    if not isinstance(data, dict) or data.get("version") != 1:
        logger.warning(f"Invalid deny-patterns schema at {path}: expected version 1")
        return out
    entries = data.get("deny")
    if not isinstance(entries, list):
        return out
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        command = _words(entry.get("command"))
        if command is None:
            continue
        unless = _words(entry.get("unless_flags")) or ()
        reason = entry.get("reason")
        if not isinstance(reason, str) or not reason.strip():
            reason = f"`{' '.join(command)}` is denied by local policy"
        out.rules.append(Rule(command, unless, reason))
    if problem and out.rules:
        out.notes.append(
            f"deny_patterns_unprotected: {problem}; its rules apply, but an agent may edit them"
        )
    return out


def check_bash(command: str) -> str | None:
    """A reason when a private rule denies the command, else None."""
    if not isinstance(command, str) or not command.strip():
        return None
    rules = load_rules()
    folded = command.casefold()
    if not any(rule.command[0].casefold() in folded for rule in rules.rules):
        return None  # no rule's head appears anywhere: nothing to walk
    for note in rules.notes:
        if note not in _warned:  # once per process, not once per command
            _warned.add(note)
            logger.warning(note)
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
