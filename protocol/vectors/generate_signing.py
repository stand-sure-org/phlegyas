"""Regenerate protocol/vectors/signing.json.

    .venv/bin/python -I protocol/vectors/generate_signing.py

ECDSA signatures are randomized, so every run produces different (equally
valid) signature bytes. The signing keys exist only in memory for the length
of the run; the file keeps public keys, payloads and signatures. Commit the
output once and only regenerate it on purpose.
"""

from __future__ import annotations

import base64
import copy
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

from signing_helpers import decision_record, high_s, make_key, public_pem  # noqa: E402

from phlegyas.signing import (  # noqa: E402
    kid_for,
    op_hash,
    operation_c14n,
    operation_of,
    signing_payload,
)

REQUEST_ID = "6f1c2b9e-4d3a-4c5b-9a8e-1f2d3c4b5a69"
BASH = operation_of("Bash", {"command": "git push origin feature/x", "timeout": 120000})
HASH = op_hash(BASH)
STAMP = "2026-12-06T14:03:22Z"


def _op_hash_cases() -> list[dict]:
    operations = [
        BASH,
        operation_of("Write", {"file_path": "/tmp/nötes.md", "content": "a/b 日\n"}),
        operation_of("mcp__x__y", {"z": [1, 2.5, None, True], "a": {"€": "", "1": 0}}),
    ]
    return [
        {"operation": op, "operation_c14n": operation_c14n(op), "op_hash": op_hash(op)}
        for op in operations
    ]


def _payload_cases(key) -> list[dict]:
    minimal = decision_record(
        request_id=REQUEST_ID, op_hash=HASH, decided_at=STAMP, key=key, decision="deny"
    )
    full = decision_record(
        request_id=REQUEST_ID,
        op_hash=HASH,
        decided_at=STAMP,
        key=key,
        kind="supervisor",
        reason="Looks fine ✓",
        evidence={"channel": "telegram", "message_id": "42", "remote_user": "u1"},
        grant_id="g-0001",
    )
    empty_reason = decision_record(
        request_id=REQUEST_ID, op_hash=HASH, decided_at=STAMP, key=key, reason=""
    )
    cases = []
    for name, record in [
        ("minimal (absent optional fields are '-')", minimal),
        ("all fields", full),
        ("empty reason is hashed, not absent", empty_reason),
    ]:
        record = {k: v for k, v in record.items() if k != "sig"}
        cases.append(
            {"name": name, "record": record, "payload": signing_payload(record).decode("utf-8")}
        )
    return cases


def _format_rejects(key) -> list[dict]:
    base = decision_record(request_id=REQUEST_ID, op_hash=HASH, decided_at=STAMP, key=key)
    base.pop("sig")

    def variant(name, **changes):
        record = copy.deepcopy(base)
        for path, value in changes.items():
            target = record
            *parents, leaf = path.split("__")
            for parent in parents:
                target = target[parent]
            if value is _DROP:
                target.pop(leaf, None)
            else:
                target[leaf] = value
        record["sig"] = "AAAA"
        return {"name": name, "record": record}

    return [
        variant("newline in request_id", request_id=REQUEST_ID + "\nx"),
        variant("space in kid", signer__kid="p256:abc def"),
        variant("field longer than 128", request_id="a" * 129),
        variant("absent marker as grant_id", grant_id="-"),
        variant("fractional seconds", decided_at="2026-12-06T14:03:22.5Z"),
        variant("offset instead of Z", decided_at="2026-12-06T14:03:22+00:00"),
        variant("unknown decision", decision="maybe"),
        variant("unknown signer kind", signer__kind="root"),
        variant("uppercase op_hash hex", op_hash=HASH.upper().replace("SHA256", "sha256")),
        variant("wrong version", v=2),
        variant("missing signer", signer=_DROP),
        variant("evidence not an object", evidence=["x"]),
        variant("reason not a string", reason=5),
    ]


class _Drop:
    pass


_DROP = _Drop()


def _verify_cases(human, relay) -> list[dict]:
    def rec(**kw):
        kw.setdefault("request_id", REQUEST_ID)
        kw.setdefault("op_hash", HASH)
        kw.setdefault("decided_at", STAMP)
        return decision_record(**kw)

    valid_human = rec(key=human, reason="ok")
    valid_relay = rec(key=relay, kind="human_remote", decision="deny")

    high = copy.deepcopy(valid_human)
    high["sig"] = base64.b64encode(high_s(base64.b64decode(high["sig"]))).decode()

    # Same r and s, but the SEQUENCE length in non-minimal long form.
    der = base64.b64decode(valid_human["sig"])
    loose = copy.deepcopy(valid_human)
    loose["sig"] = base64.b64encode(der[:1] + bytes([0x81]) + der[1:]).decode()

    tampered = copy.deepcopy(valid_human)
    tampered["reason"] = "ok, and something else"

    wrong_key = rec(key=relay, kind="human", kid=kid_for(human.public_key()))
    kid_mismatch = rec(key=human, kid="p256:" + "0" * 32)
    supervisor = rec(key=human, kind="supervisor")

    return [
        {"name": "valid human approve", "record": valid_human, "valid": True},
        {"name": "valid human_remote deny", "record": valid_relay, "valid": True},
        {"name": "high-S signature", "record": high, "valid": False},
        {"name": "non-strict DER", "record": loose, "valid": False},
        {"name": "reason changed after signing", "record": tampered, "valid": False},
        {"name": "human kind signed with the relay key", "record": wrong_key, "valid": False},
        {"name": "kid does not match the anchor", "record": kid_mismatch, "valid": False},
        {"name": "supervisor without a grant (pre-P3)", "record": supervisor, "valid": False},
    ]


def main() -> None:
    human, relay = make_key(), make_key()
    vectors = {
        "description": (
            "Signed decision contract (DESIGN section 5). Verify-only: public keys, "
            "payloads and signatures; no private keys. Regenerate with "
            "protocol/vectors/generate_signing.py."
        ),
        "op_hash": _op_hash_cases(),
        "payloads": _payload_cases(human),
        "format_rejects": _format_rejects(human),
        "verify": {
            "anchors": {
                "human": public_pem(human).decode(),
                "human_remote": public_pem(relay).decode(),
            },
            "cases": _verify_cases(human, relay),
        },
    }
    out = Path(__file__).with_name("signing.json")
    out.write_text(json.dumps(vectors, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"wrote {out}")


if __name__ == "__main__":
    main()
