"""
phlegyas-rules: pin ask-gate standing rules (Rego compiled to Wasm) in the trust store.

Like ``phlegyas-trust``, it never writes the root-owned store: ``build`` and ``remove``
print the complete new store on stdout, and on stderr the steps to copy it to a root-owned
folder, review that copy and install it.

    opa build -t wasm -e phlegyas/askgate/covers -e phlegyas/askgate/rules_for_role \\
        rules.rego -o /tmp/askgate.tar.gz
    phlegyas-rules build /tmp/askgate.tar.gz --note "v1" > /tmp/trusted.json   # then install

    phlegyas-rules show                       # what is installed, and whether it loads
    phlegyas-rules check --cwd ~/src/repo [--unattended] [--class merge_own_pr_green]
    phlegyas-rules check --wasm /tmp/askgate.tar.gz --cwd ...   # try a build before pinning
    phlegyas-rules remove > /tmp/trusted.json                   # then install

Only ``policy.wasm`` is pinned, never the bundle's Rego source. A module that needs host
built-ins (``http.send`` and the like) is refused.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import io
import json
import sys
import tarfile
from datetime import UTC, datetime
from pathlib import Path

from phlegyas import askgate, opa_wasm, trust_cli
from phlegyas.tier2_5_trust import ScriptTrustStore

_BUNDLE_MEMBERS = ("/policy.wasm", "policy.wasm")
_MAX_INPUT_BYTES = 8 * 1024 * 1024  # a module or an opa bundle


def read_module(path: Path) -> bytes:
    """``policy.wasm`` from a raw module or an ``opa build`` bundle (read in memory only)."""
    with path.open("rb") as fh:
        data = fh.read(_MAX_INPUT_BYTES + 1)
    if len(data) > _MAX_INPUT_BYTES:
        raise ValueError(f"{path} is larger than {_MAX_INPUT_BYTES} bytes")
    if data[:4] == b"\x00asm":
        return data
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as tar:
            for name in _BUNDLE_MEMBERS:
                try:
                    member = tar.getmember(name)
                except KeyError:
                    continue
                if not member.isreg() or member.size > askgate.MAX_WASM_BYTES:
                    raise ValueError(f"{name} in the bundle is not a small regular file")
                extracted = tar.extractfile(member)
                if extracted is not None:
                    return extracted.read()
    except tarfile.TarError as exc:
        raise ValueError(f"{path} is neither a Wasm module nor an opa bundle: {exc}") from exc
    raise ValueError(f"{path}: bundle has no policy.wasm (build with opa build -t wasm)")


def _check_module(wasm: bytes) -> opa_wasm.Policy:
    if len(wasm) > askgate.MAX_WASM_BYTES:
        raise ValueError(f"module is {len(wasm)} bytes; the limit is {askgate.MAX_WASM_BYTES}")
    pol = opa_wasm.Policy(wasm)
    if set(pol.entrypoints) != askgate.ENTRYPOINTS:
        raise ValueError(
            f"module entrypoints are {sorted(pol.entrypoints)}; build with exactly "
            + " ".join(f"-e {e}" for e in sorted(askgate.ENTRYPOINTS))
        )
    return pol


def build_section(wasm: bytes, note: str = "", now: datetime | None = None) -> dict:
    _check_module(wasm)
    section = {
        "version": askgate.SECTION_VERSION,
        "wasm_sha256": "sha256:" + hashlib.sha256(wasm).hexdigest(),
        "wasm_b64": base64.b64encode(wasm).decode("ascii"),
        "entrypoints": sorted(askgate.ENTRYPOINTS),
        "approved_at": (now or datetime.now(UTC)).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    if note:
        section["note"] = note
    askgate.decode_section(section)  # the runtime's own strict check
    return section


def _load_store(store_arg: str | None) -> ScriptTrustStore:
    return trust_cli._load(store_arg)


def cmd_build(args: argparse.Namespace) -> int:
    try:
        section = build_section(read_module(Path(args.module)), args.note)
    except (OSError, ValueError, opa_wasm.PolicyError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    store = _load_store(args.store)
    store.set_section(askgate.SECTION_KEY, section)
    trust_cli._emit(store)
    return 0


def cmd_remove(args: argparse.Namespace) -> int:
    store = _load_store(args.store)
    if not store.remove_section(askgate.SECTION_KEY):
        print("No standing rules are installed; nothing to remove.", file=sys.stderr)
        return 1
    trust_cli._emit(store)
    return 0


def cmd_show(args: argparse.Namespace) -> int:
    store = _load_store(args.store)
    section = store.section(askgate.SECTION_KEY)
    rules = askgate.load_standing_rules(store)
    if section is None:
        print("No standing rules installed.")
        return 0
    summary = (
        {k: section.get(k) for k in ("version", "wasm_sha256", "approved_at", "note")}
        if isinstance(section, dict)
        else {}
    )
    summary["valid"] = rules.valid
    if rules.notes:
        summary["notes"] = list(rules.notes)
    print(json.dumps(summary, indent=2))
    return 0 if rules.valid else 1


def cmd_check(args: argparse.Namespace) -> int:
    env = {"PHLEGYAS_NONINTERACTIVE": "1"} if args.unattended else {}
    role = askgate.resolve_role({"cwd": str(Path(args.cwd).expanduser().resolve())}, env)
    if args.wasm:
        try:
            wasm = read_module(Path(args.wasm))
            _check_module(wasm)
        except (OSError, ValueError, opa_wasm.PolicyError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1
        rules = askgate.StandingRules(wasm, present=True)
    else:
        rules = askgate.load_standing_rules(_load_store(args.store))
    out: dict = {"role": role.as_input(), "valid": rules.valid}
    if rules.notes:
        out["notes"] = list(rules.notes)
    out["rules_for_role"] = rules.rules_for_role(role)
    if args.question_class:
        out["question_class"] = args.question_class
        out["covered_by"] = rules.covers(role, args.question_class)
    print(json.dumps(out, indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="phlegyas-rules",
        description="Pin ask-gate standing rules (OPA Wasm) in the trust store.",
    )
    parser.add_argument("--store", help="Read this store instead of the installed one")
    sub = parser.add_subparsers(dest="command", required=True)
    b = sub.add_parser("build", help="Print the store with these rules pinned")
    b.add_argument("module", help="policy.wasm, or the bundle from opa build -t wasm")
    b.add_argument("--note", default="", help="Why, or which version")
    b.set_defaults(func=cmd_build)
    sub.add_parser("show", help="Show the installed rules").set_defaults(func=cmd_show)
    r = sub.add_parser("remove", help="Print the store without standing rules")
    r.set_defaults(func=cmd_remove)
    c = sub.add_parser("check", help="Evaluate rules for a working directory")
    c.add_argument("--cwd", default=".", help="Working directory to resolve the role from")
    c.add_argument("--unattended", action="store_true", help="Resolve as an unattended session")
    c.add_argument(
        "--class", dest="question_class", choices=sorted(askgate.QUESTION_CLASSES),
        help="Also ask which rule covers this question class",
    )  # fmt: skip
    c.add_argument("--wasm", help="Evaluate this module or bundle instead of the installed rules")
    c.set_defaults(func=cmd_check)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
