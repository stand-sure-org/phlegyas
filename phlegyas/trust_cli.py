"""
phlegyas-trust: manage the Tier 2.5 script trust store.

The store is root-owned (``/Library/Application Support/Phlegyas/trusted-scripts.json``)
so agents can't add to it. This CLI therefore never writes it: ``trust`` and
``--revoke`` print the complete new store on stdout, plus the ``sudo`` steps to
review it and put it in place, on stderr.

    phlegyas-trust ~/.claude/hooks/agent-git-guarded.sh \\
        --with ~/.claude/hooks/agent-git-policy.sh --note "bot commits" > /tmp/trusted.json
    # then run the printed sudo steps: copy it to a root-owned folder, read it, install it

    # A program pinned for some subcommands only (path must be called in full):
    phlegyas-trust ~/.local/bin/mytool --subcommand audit --subcommand "pr watch" \\
        --deny-flag "pr watch:--on-merge" --note "v0.1.0" > /tmp/trusted.json

    phlegyas-trust --list
    phlegyas-trust --verify
    phlegyas-trust --revoke /path/to/script.sh > /tmp/trusted.json   # then install
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from phlegyas import tier2_5_trust
from phlegyas.tier2_5_trust import ScriptTrustStore


def _load(store_arg: str | None) -> ScriptTrustStore:
    if store_arg:
        store = ScriptTrustStore(Path(store_arg))
    else:
        store = tier2_5_trust.load_trust_store()
    for note in store.notes:
        print(f"Warning: {note} (starting from an empty store)", file=sys.stderr)
    return store


def _emit(store: ScriptTrustStore) -> None:
    sys.stdout.write(store.to_json())
    target = tier2_5_trust.TRUST_STORE_PATH
    copy = target.parent / "incoming" / target.name
    # A bare name could resolve to a file an agent can write, so name a root-owned program.
    cli = target.parent / "runtime/current/bin/phlegyas-trust"
    review = f'"{cli}" --list --store' if cli.is_file() else "/bin/cat -v"
    print(
        "\nThe complete new store is on stdout. Save it, copy it to a root-owned folder where no"
        "\nagent can change it, read that copy, and only then install it:\n"
        f'  sudo install -d -o root -g wheel -m 755 "{target.parent}" "{copy.parent}"\n'
        f'  sudo install -o root -g wheel -m 644 <saved-file> "{copy}"\n'
        f'  {review} "{copy}"\n'
        f'  sudo install -o root -g wheel -m 644 "{copy}" "{target}"',
        file=sys.stderr,
    )


def _shown(value: object) -> str:
    """Text from the store with anything that could redraw or reorder the screen escaped."""
    return "".join(
        c if c.isprintable() else c.encode("unicode_escape").decode("ascii") for c in str(value)
    )


def _list_sections(store: ScriptTrustStore) -> bool:
    """Everything that isn't a script or a binary, long values shortened. False if none."""
    sections = store.sections()
    for name, value in sorted(sections.items()):
        print(f"Section {_shown(name)}:")
        items = value.items() if isinstance(value, dict) else [("value", value)]
        for key, item in items:
            text = _shown(json.dumps(item) if not isinstance(item, str) else item)
            if len(text) > 200:
                text = f"{text[:40]}... ({len(text)} characters)"
            print(f"    {_shown(key)}: {text}")
        print()
    return bool(sections)


def cmd_trust_binary(args: argparse.Namespace) -> int:
    if args.with_:
        print("Error: --with is for scripts; a pinned binary takes --subcommand", file=sys.stderr)
        return 1
    subcommands = [s.split() for s in args.subcommand]
    names = {" ".join(words) for words in subcommands}
    deny: dict[str, list[str]] = {}
    for spec in args.deny_flag or ():
        sub, sep, flag = spec.rpartition(":")
        sub = " ".join(sub.split())
        if not sep or sub not in names:
            print(f"Error: --deny-flag {spec!r} must name a listed subcommand", file=sys.stderr)
            return 1
        deny.setdefault(sub, []).append(flag)
    store = _load(args.store)
    try:
        entry = store.trust_binary(args.path, subcommands, deny_flags=deny, note=args.note)
    except (FileNotFoundError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    print(
        f"Pinning {Path(args.path).resolve()} ({entry['content_hash']}) "
        f"for subcommands: {', '.join(sorted(names))}",
        file=sys.stderr,
    )
    _emit(store)
    return 0


def cmd_trust(args: argparse.Namespace) -> int:
    if args.subcommand:
        return cmd_trust_binary(args)
    if args.deny_flag:
        print("Error: --deny-flag needs --subcommand", file=sys.stderr)
        return 1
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
    store = _load(args.store)
    entries = store.list_trusted()
    binaries = store.list_binaries()
    sections = _list_sections(store)
    if binaries:
        print(f"Pinned binaries ({len(binaries)}), full path only:")
        for path, entry in sorted(binaries.items()):
            print(f"\n  {_shown(path)}")
            print(f"    hash:        {entry['content_hash']}")
            print(f"    approved_at: {_shown(entry.get('approved_at', '?'))}")
            if entry.get("note"):
                print(f"    note:        {_shown(entry['note'])}")
            for sub in entry["subcommands"]:
                refused = sub.get("deny_flags")
                extra = f" (refuses {', '.join(refused)})" if refused else ""
                print(f"    subcommand:  {_shown(' '.join(sub['words']) + extra)}")
        if entries:
            print()
    if not entries:
        if not binaries and not sections:
            print("No trusted scripts.")
        return 0
    print(f"Trusted scripts ({len(entries)}):")
    for path, entry in sorted(entries.items()):
        print(f"\n  {_shown(path)}")
        print(f"    hash:        {entry['content_hash']}")
        print(f"    approved_at: {_shown(entry.get('approved_at', '?'))}")
        if entry.get("note"):
            print(f"    note:        {_shown(entry['note'])}")
        for dep, digest in entry.get("dependencies", {}).items():
            print(f"    depends on:  {_shown(dep)} ({digest})")
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    store = _load(args.store)
    problems = store.verify()
    if not problems:
        n_bin = len(store.list_binaries())
        binaries = f" and {n_bin} pinned binar{'y' if n_bin == 1 else 'ies'}" if n_bin else ""
        print(f"All {len(store.list_trusted())} trusted script(s){binaries} verified.")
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
    parser.add_argument(
        "--subcommand",
        action="append",
        metavar="WORDS",
        help='Pin PATH as a binary for this subcommand only, e.g. "hooks doctor" (repeatable)',
    )
    parser.add_argument(
        "--deny-flag",
        action="append",
        metavar="SUBCOMMAND:FLAG",
        help='A flag a pinned subcommand must not get, e.g. "pr watch:--on-merge"',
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
