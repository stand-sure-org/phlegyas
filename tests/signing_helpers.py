"""Test-only signing helpers.

phlegyas itself never signs (DESIGN section 2.1). Tests stand in for the app
with throwaway keys generated in memory; no private key is ever written to
the repository.
"""

from __future__ import annotations

import base64
import copy
from datetime import UTC, datetime
from typing import Any

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)

from phlegyas.signing import _P256_N, kid_for, signing_payload


def make_key() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(ec.SECP256R1())


def public_pem(key: ec.EllipticCurvePrivateKey) -> bytes:
    return key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def sign_payload(payload: bytes, key: ec.EllipticCurvePrivateKey) -> bytes:
    """Low-S DER signature (what the app produces)."""
    r, s = decode_dss_signature(key.sign(payload, ec.ECDSA(hashes.SHA256())))
    if s > _P256_N // 2:
        s = _P256_N - s
    return encode_dss_signature(r, s)


def high_s(signature: bytes) -> bytes:
    r, s = decode_dss_signature(signature)
    return encode_dss_signature(r, _P256_N - s)


def utc_stamp(when: datetime) -> str:
    return when.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def decision_record(
    *,
    request_id: str,
    op_hash: str,
    decision: str = "approve",
    decided_at: str | datetime | None = None,
    kind: str = "human",
    key: ec.EllipticCurvePrivateKey,
    reason: str | None = None,
    evidence: dict[str, Any] | None = None,
    grant_id: str | None = None,
    kid: str | None = None,
) -> dict[str, Any]:
    """A signed decision record as the app would write it."""
    if decided_at is None:
        decided_at = datetime.now(UTC)
    if isinstance(decided_at, datetime):
        decided_at = utc_stamp(decided_at)
    record: dict[str, Any] = {
        "v": 1,
        "request_id": request_id,
        "op_hash": op_hash,
        "decision": decision,
        "decided_at": decided_at,
        "signer": {"kind": kind, "kid": kid or kid_for(key.public_key())},
    }
    if reason is not None:
        record["reason"] = reason
    if evidence is not None:
        record["evidence"] = evidence
    if grant_id is not None:
        record["grant_id"] = grant_id
    record["sig"] = base64.b64encode(sign_payload(signing_payload(record), key)).decode()
    return record


def resign(record: dict[str, Any], key: ec.EllipticCurvePrivateKey) -> dict[str, Any]:
    """Copy of `record` with a fresh signature over its current fields."""
    out = copy.deepcopy(record)
    out.pop("sig", None)
    out["sig"] = base64.b64encode(sign_payload(signing_payload(out), key)).decode()
    return out
