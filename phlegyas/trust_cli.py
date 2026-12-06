"""
phlegyas-trust: manage the Tier 2.5 script trust store.

The store is root-owned (``/Library/Application Support/Phlegyas/trusted-scripts.json``)
so agents can't add to it. This CLI therefore never writes it: ``trust`` and
``--revoke`` print the complete new store on stdout, plus the ``sudo install``
line to put it in place, on stderr.

    phlegyas-trust ~/.claude/hooks/agent-git-guarded.sh \\
        --with ~/.claude/hooks/agent-git-policy.sh --note "bot commits" > /tmp/trusted.json
    sudo install -o root -g wheel -m 644 /tmp/trusted.json \\
        "/Library/Application Support/Phlegyas/trusted-scripts.json"

    phlegyas-trust --list
    phlegyas-trust --verify
    phlegyas-trust --revoke /path/to/script.sh > /tmp/trusted.json   # then install
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from phlegyas import tier2_5_trust
from phlegyas.tier2_5_trust import ScriptTrustStore


def _load(store_arg: str | None) -> ScriptTrustStore:
    if store_arg:
        return ScriptTrustStore(Path(store_arg))
    store = tier2_5_trust.load_trust_store()
    for note in store.notes:
        print(f"Warning: {note} (starting from an empty store)", file=sys.stderr)
    return store


def _emit(store: ScriptTrustStore) -> None:
    sys.stdout.write(store.to_json())
    target = tier2_5_trust.TRUST_STORE_PATH
    print(
        "\nThe complete new store is on stdout. Save it, then install it as root:\n"
        f'  sudo install -d -o root -g wheel -m 755 "{target.parent}"\n'
        f'  sudo install -o root -g wheel -m 644 <saved-file> "{target}"',
        file=sys.stderr,
    )


def cmd_trust(args: argparse.Namespace) -> int:
    store = _load(args.store)
    try:
        entry = store.trust(args.path, note=args.note, dependencies=args.with_ or ())
    except (FileNotFoundError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    print(f"Trusting {Path(args.path).resolve()} ({entry['content_hash']})", file=sys.stderr)
    for dep, digest in entry.get("dependencies", {}).items():
        print(f"  pinned dependency {dep} ({digest})", file=sys.stderr)
    _emit(store)
    return 0


def cmd_revoke(args: argparse.Namespace) -> int:
    store = _load(args.store)
    if not store.revoke(args.revoke):
        print(f"Not in the trust store: {args.revoke}", file=sys.stderr)
        return 1
    print(f"Revoking {Path(args.revoke).resolve()}", file=sys.stderr)
    _emit(store)
    return 0


def cmd_list(args: argparse.Namespace) -> int:
    entries = _load(args.store).list_trusted()
    if not entries:
        print("No trusted scripts.")
        return 0
    print(f"Trusted scripts ({len(entries)}):")
    for path, entry in sorted(entries.items()):
        print(f"\n  {path}")
        print(f"    hash:        {entry['content_hash']}")
        print(f"    approved_at: {entry.get('approved_at', '?')}")
        if entry.get("note"):
            print(f"    note:        {entry['note']}")
        for dep, digest in entry.get("dependencies", {}).items():
            print(f"    depends on:  {dep} ({digest})")
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    store = _load(args.store)
    problems = store.verify()
    if not problems:
        print(f"All {len(store.list_trusted())} trusted script(s) verified.")
        return 0
    print(f"Found {len(problems)} problem(s):", file=sys.stderr)
    for p in problems:
        label = {"file_missing": "MISSING", "hash_mismatch": "HASH CHANGED"}.get(
            p["issue"], p["issue"].upper()
        )
        suffix = f" (dependency of {p['dependency_of']})" if "dependency_of" in p else ""
        print(f"  {label:<12} {p['path']}{suffix}", file=sys.stderr)
        if "current_hash" in p:
            print(f"    stored:  {p['stored_hash']}", file=sys.stderr)
            print(f"    current: {p['current_hash']}", file=sys.stderr)
    return 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="phlegyas-trust",
        description="Manage the Tier 2.5 script trust store (prints; root installs).",
    )
    parser.add_argument("path", nargs="?", help="Script to trust")
    parser.add_argument("--note", default="", help="Why this script is trusted")
    parser.add_argument(
        "--with",
        dest="with_",
        action="append",
        metavar="DEP",
        help="Also pin a file the script sources or runs (repeatable)",
    )
    actions = parser.add_mutually_exclusive_group()
    actions.add_argument("--list", action="store_true", help="List trusted scripts")
    actions.add_argument("--revoke", metavar="SCRIPT_PATH", help="Revoke a script")
    actions.add_argument("--verify", action="store_true", help="Re-check every pinned hash")
    parser.add_argument(
        "--store",
        metavar="PATH",
        help="Read this store instead of the installed one (never written)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.list:
        return cmd_list(args)
    if args.revoke:
        return cmd_revoke(args)
    if args.verify:
        return cmd_verify(args)
    if args.path:
        return cmd_trust(args)
    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
