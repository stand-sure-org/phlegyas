"""
phlegyas-tune draft: a tighter copy of an installed settings file, for a human to install.

    phlegyas-tune draft policy --enforce merge_admin --enforce-skipped > /tmp/policy.json
    phlegyas-tune draft safe-patterns --remove '^make ' > /tmp/safe-patterns.json

It only tightens: a check goes up to ``enforce``, or a rule that approves calls goes away. What
to change comes from the flags and the rest from the installed file. Agents write the text in
the guard's log, so nothing here may read it: this module must not import ``tune`` or
``tune_log`` (a test holds that). Design: ``.specify/features/phlegyas-tune/DESIGN.md``.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from phlegyas import policy as policy_mod
from phlegyas import tier2_safe
from phlegyas.cli_output import install_steps, shown
from phlegyas.tier2_safe import SafePatternStore

_SHOWN_CHARS = 200
_SETUP = "Nothing to start from. phlegyas-setup installs this file properly."


class DraftError(Exception):
    """Why there is no draft."""


def _dump(data: dict[str, Any]) -> bytes:
    # ASCII only, so the review copy can't hide a character.
    return (json.dumps(data, indent=2) + "\n").encode("ascii")


# --- policy.json -------------------------------------------------------------------------


def draft_policy(classes: list[str], *, skipped: bool) -> tuple[bytes, list[str]]:
    """The installed policy with these checks on ``enforce``, and what changed."""
    path = policy_mod.POLICY_PATH
    uid = policy_mod.REQUIRED_UID
    try:
        problem = policy_mod.check_owner_and_mode(
            path, uid, "file"
        ) or policy_mod.check_owner_and_mode(path.parent, uid, "directory")
        raw = path.read_bytes()
    except OSError as exc:
        raise DraftError(f"can't read {path}: {exc.strerror}. {_SETUP}") from exc
    if problem:
        # The guard ignores such a file. Copying it would install whatever an agent put there.
        raise DraftError(f"the guard doesn't use this file: {problem}. {_SETUP}")
    before = policy_mod.parse_policy(raw, path)
    if not before.protected:
        raise DraftError(f"{'; '.join(before.notes)}. {_SETUP}")

    data = json.loads(raw)
    by_class = dict(before.gated_actions_by_class)
    changes = []
    for cls in dict.fromkeys(classes):
        mode = policy_mod.gated_mode(before, (cls,))
        if mode == "enforce":
            changes.append(f"{cls}: already enforced")
            continue
        by_class[cls] = "enforce"
        data["gated_actions_by_class"] = by_class
        changes.append(f"{cls}: {mode} -> enforce")
    if skipped:
        mode = before.skipped_approvals
        if mode == "enforce":
            changes.append("skipped_approvals: already enforced")
        else:
            data["skipped_approvals"] = "enforce"
            changes.append(f"skipped_approvals: {mode} -> enforce")

    wanted = before.replace(
        gated_actions_by_class=by_class,
        skipped_approvals="enforce" if skipped else before.skipped_approvals,
    )
    if wanted == before:
        raise DraftError(f"nothing to change ({'; '.join(changes)})")
    draft = _dump(data)
    if policy_mod.parse_policy(draft, path) != wanted:
        raise DraftError("the guard would read the draft differently; no draft printed")
    return draft, changes


# --- safe-patterns.json ------------------------------------------------------------------


def _bash_rules(store: SafePatternStore) -> list[tuple[str, int, str]]:
    return [(p.pattern, p.flags, category) for p, category in store.bash_patterns]


def _text(entry: Any) -> Any:
    """What ``--remove`` is compared with: a safe_bash entry's regex, else the entry."""
    return entry.get("regex") if isinstance(entry, dict) else entry


def draft_safe_patterns(remove: list[str]) -> tuple[bytes, list[str]]:
    """The installed safe patterns without these rules, and what went."""
    path = tier2_safe.SAFE_PATTERNS_PATH
    read = SafePatternStore._read(path)
    if read is None:
        raise DraftError(f"{path} is missing or unreadable. {_SETUP}")
    raw, problem = read
    if problem:
        raise DraftError(f"the guard doesn't use this file's safe rules: {problem}. {_SETUP}")
    before = SafePatternStore.parse(raw, path)
    if before is None:
        raise DraftError(f"{path} is invalid, so the guard ignores it. {_SETUP}")

    data = json.loads(raw)
    patterns = data.get("patterns", {})
    gone = list(dict.fromkeys(remove))
    changes = []
    for rule in gone:
        name = shown(rule, _SHOWN_CHARS)
        found = False
        for key in tier2_safe._LOOSENING_KEYS:
            entries = patterns.get(key)
            if not isinstance(entries, list):
                continue
            kept = [e for e in entries if _text(e) != rule]
            if count := len(entries) - len(kept):
                found = True
                patterns[key] = kept
                copies = f" ({count} entries)" if count > 1 else ""
                changes.append(f"{key}: removed {name}{copies}")
        if found:
            continue
        if rule in before.sensitive_files:
            raise DraftError(
                f"{name} is in sensitive_files, which stops approvals. Removing it would loosen "
                "the guard, so edit that by hand"
            )
        raise DraftError(
            f"no safe rule is exactly {name}. Copy it from {path}: the report shortens long rules"
        )

    draft = _dump(data)
    after = SafePatternStore.parse(draft, path)
    if (
        after is None
        or after.sensitive_files != before.sensitive_files
        or _bash_rules(after) != [r for r in _bash_rules(before) if r[0] not in gone]
        or after.tool_names != before.tool_names - set(gone)
        or after.write_dirs != [d for d in before.write_dirs if d not in gone]
    ):
        raise DraftError("the guard would read the draft differently; no draft printed")
    return draft, changes


# --- CLI ---------------------------------------------------------------------------------


def _print(draft: bytes, changes: list[str], target: Path, what: str) -> int:
    sys.stdout.write(draft.decode("ascii"))
    lines = "\n".join(f"  {c}" for c in changes)
    print(f"Changes from {target}:\n{lines}", file=sys.stderr)
    print(install_steps(target, what=what), file=sys.stderr)
    return 0


def _error(message: str) -> int:
    print(f"Error: {shown(message)}", file=sys.stderr)
    return 1


def cmd_policy(args: argparse.Namespace) -> int:
    if not args.enforce and not args.enforce_skipped:
        return _error("say what to enforce: --enforce CLASS or --enforce-skipped")
    try:
        draft, changes = draft_policy(args.enforce, skipped=args.enforce_skipped)
    except DraftError as exc:
        return _error(str(exc))
    return _print(draft, changes, policy_mod.POLICY_PATH, "policy")


def cmd_safe_patterns(args: argparse.Namespace) -> int:
    try:
        draft, changes = draft_safe_patterns(args.remove)
    except DraftError as exc:
        return _error(str(exc))
    return _print(draft, changes, tier2_safe.SAFE_PATTERNS_PATH, "safe-patterns file")


def add_parser(commands: Any) -> None:
    """Add ``draft`` to the ``phlegyas-tune`` command."""
    draft = commands.add_parser(
        "draft", help="Print a tighter copy of an installed file; a human installs it"
    )
    files = draft.add_subparsers(dest="file", required=True)
    p = files.add_parser("policy", help="Raise checks in policy.json to enforce")
    p.add_argument(
        "--enforce", action="append", default=[], metavar="CLASS", choices=policy_mod.GATE_CLASSES,
        help=f"Enforce this gated class (repeatable): {', '.join(policy_mod.GATE_CLASSES)}",
    )  # fmt: skip
    p.add_argument(
        "--enforce-skipped", action="store_true",
        help="Enforce the check on sessions that skip approvals",
    )  # fmt: skip
    p.set_defaults(func=cmd_policy)
    s = files.add_parser("safe-patterns", help="Remove rules from safe-patterns.json")
    s.add_argument(
        "--remove", action="append", required=True, metavar="RULE",
        help="The exact regex, tool or folder to remove (repeatable). "
        "Use --remove=RULE if it starts with a dash",
    )  # fmt: skip
    s.set_defaults(func=cmd_safe_patterns)
