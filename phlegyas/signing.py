"""
Signed decision contract (DESIGN section 5).

This module only *verifies*. There is deliberately no human signer in
Python: a key any same-user agent could use is the status flip with extra
steps (DESIGN section 2.1). Signatures come from the app (P2, Secure
Enclave) and, later, from supervisors holding a human-signed grant (P3).

Frozen pieces (the protocol vectors depend on them):

* ``op_hash = "sha256:" + hex(sha256(JCS({"tool_name", "input"})))``
* the newline-joined signing payload (section 5.4) with a per-object domain
  tag and a strict field charset, so no field can shift another;
* ECDSA P-256 / SHA-256, strict DER, low-S only;
* ``kid = "p256:" + first 32 hex of sha256(SubjectPublicKeyInfo DER)``;
* each signer kind verifies only against its own key (section 5.5).
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import os
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)

from phlegyas.jcs import CanonicalizationError, canonical_bytes, canonicalize
from phlegyas.policy import REQUIRED_UID, check_owner_and_mode

DECISION_DOMAIN = "phlegyas-decision-v1"
DECISION_VERSION = 1
DECISIONS = ("approve", "deny", "escalate", "extend")
SIGNER_KINDS = ("human", "human_remote", "supervisor")
ABSENT = "-"

TRUST_DIR = Path("/Library/Application Support/Phlegyas/trust")
_ANCHOR_FILES = {"human": "human.pub", "human_remote": "relay.pub"}

_FIELD_RE = re.compile(r"^[A-Za-z0-9._:+-]{1,128}$")
_DECIDED_AT_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
_SIG_MAX_BYTES = 80  # DER P-256 signatures are at most 72 bytes
# Order n of the P-256 group; low-S means s <= n // 2.
_P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


class DecisionFormatError(ValueError):
    """A decision record is malformed; it is dropped before verification."""


class SignatureError(ValueError):
    """A signature does not verify (or is not in the one accepted encoding)."""


# ---------------------------------------------------------------------------
# Operation hashing
# ---------------------------------------------------------------------------


def operation_of(tool_name: str, tool_input: Any) -> dict[str, Any]:
    """The object that op_hash covers."""
    return {"tool_name": tool_name, "input": tool_input}


def operation_c14n(operation: dict[str, Any]) -> str:
    """Exact RFC 8785 text of an operation (stored in the pending record)."""
    return canonicalize(operation)


def sha256_tag(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def op_hash(operation: dict[str, Any]) -> str:
    """``sha256:<hex>`` over the canonical operation. Raises CanonicalizationError."""
    return sha256_tag(canonical_bytes(operation))


# ---------------------------------------------------------------------------
# Decision records
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Decision:
    """A parsed, charset-checked decision record. Not yet verified."""

    request_id: str
    op_hash: str
    decision: str
    decided_at: datetime
    signer_kind: str
    signer_kid: str
    grant_id: str | None
    reason: str | None
    evidence: dict[str, Any] | None
    signature: bytes
    payload: bytes


def _field(raw: dict[str, Any], name: str, value: Any = None) -> str:
    value = raw.get(name) if value is None else value
    if not isinstance(value, str) or not _FIELD_RE.match(value):
        raise DecisionFormatError(f"{name} is missing or outside the allowed charset")
    if value == ABSENT:
        raise DecisionFormatError(f"{name} must not be the absent marker {ABSENT!r}")
    return value


def signing_payload(raw: dict[str, Any]) -> bytes:
    """Build the frozen section 5.4 payload from a decision record.

    Validates every signed field; raises DecisionFormatError.
    """
    if not isinstance(raw, dict):
        raise DecisionFormatError("decision record is not a JSON object")
    if raw.get("v") != DECISION_VERSION or isinstance(raw.get("v"), bool):
        raise DecisionFormatError(f"v must be {DECISION_VERSION}")

    request_id = _field(raw, "request_id")
    hash_value = _field(raw, "op_hash")
    if not re.match(r"^sha256:[0-9a-f]{64}$", hash_value):
        raise DecisionFormatError("op_hash must be sha256:<64 lowercase hex>")
    decision = _field(raw, "decision")
    if decision not in DECISIONS:
        raise DecisionFormatError(f"decision must be one of {DECISIONS}")
    decided_at = raw.get("decided_at")
    if not isinstance(decided_at, str) or not _DECIDED_AT_RE.match(decided_at):
        raise DecisionFormatError("decided_at must be RFC 3339 UTC, whole seconds, Z suffix")

    signer = raw.get("signer")
    if not isinstance(signer, dict):
        raise DecisionFormatError("signer must be an object")
    kind = _field(raw, "signer.kind", signer.get("kind"))
    if kind not in SIGNER_KINDS:
        raise DecisionFormatError(f"signer.kind must be one of {SIGNER_KINDS}")
    kid = _field(raw, "signer.kid", signer.get("kid"))

    grant_id = raw.get("grant_id")
    grant_field = ABSENT if grant_id is None else _field(raw, "grant_id")

    reason = raw.get("reason")
    if reason is not None and not isinstance(reason, str):
        raise DecisionFormatError("reason must be a string")
    reason_field = ABSENT if reason is None else sha256_tag(reason.encode("utf-8"))

    evidence = raw.get("evidence")
    if evidence is not None and not isinstance(evidence, dict):
        raise DecisionFormatError("evidence must be an object")
    try:
        evidence_field = ABSENT if evidence is None else sha256_tag(canonical_bytes(evidence))
    except (CanonicalizationError, UnicodeEncodeError) as exc:
        raise DecisionFormatError(f"evidence cannot be canonicalized: {exc}") from exc

    lines = [
        DECISION_DOMAIN,
        request_id,
        hash_value,
        decision,
        decided_at,
        kind,
        kid,
        grant_field,
        reason_field,
        evidence_field,
    ]
    return "\n".join(lines).encode("utf-8")


def parse_decision(raw: Any) -> Decision:
    """Validate a decision record and extract its signature. Raises DecisionFormatError."""
    payload = signing_payload(raw)
    sig_text = raw.get("sig")
    if not isinstance(sig_text, str) or len(sig_text) > 4 * _SIG_MAX_BYTES:
        raise DecisionFormatError("sig must be base64 text")
    try:
        signature = base64.b64decode(sig_text, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise DecisionFormatError("sig is not valid base64") from exc

    signer = raw["signer"]
    return Decision(
        request_id=raw["request_id"],
        op_hash=raw["op_hash"],
        decision=raw["decision"],
        decided_at=datetime.strptime(raw["decided_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC),
        signer_kind=signer["kind"],
        signer_kid=signer["kid"],
        grant_id=raw.get("grant_id"),
        reason=raw.get("reason"),
        evidence=raw.get("evidence"),
        signature=signature,
        payload=payload,
    )


# ---------------------------------------------------------------------------
# Keys and signatures
# ---------------------------------------------------------------------------


def kid_for(public_key: ec.EllipticCurvePublicKey) -> str:
    spki = public_key.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return "p256:" + hashlib.sha256(spki).hexdigest()[:32]


def load_public_key_pem(data: bytes) -> ec.EllipticCurvePublicKey:
    """Load a PEM SubjectPublicKeyInfo; only P-256 is accepted."""
    key = serialization.load_pem_public_key(data)
    if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1):
        raise ValueError("trust anchor must be an EC P-256 public key")
    return key


def verify_signature(
    payload: bytes, signature: bytes, public_key: ec.EllipticCurvePublicKey
) -> None:
    """Verify ECDSA P-256/SHA-256. Only strict DER with low S is accepted."""
    if len(signature) > _SIG_MAX_BYTES:
        raise SignatureError("signature too long")
    try:
        r, s = decode_dss_signature(signature)
    except ValueError as exc:
        raise SignatureError("signature is not DER") from exc
    if encode_dss_signature(r, s) != signature:
        raise SignatureError("signature is not strict DER")
    if not (0 < r < _P256_N and 0 < s < _P256_N):
        raise SignatureError("signature values out of range")
    if s > _P256_N // 2:
        raise SignatureError("high-S signature")
    try:
        public_key.verify(signature, payload, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature as exc:
        raise SignatureError("signature does not verify") from exc


# ---------------------------------------------------------------------------
# Trust anchors
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class TrustAnchors:
    """Public keys each signer kind is bound to (section 5.5)."""

    human: ec.EllipticCurvePublicKey | None = None
    human_remote: ec.EllipticCurvePublicKey | None = None
    notes: tuple[str, ...] = field(default_factory=tuple)

    def key_for(self, kind: str) -> ec.EllipticCurvePublicKey | None:
        """The only key that may verify `kind`. Supervisors need a P3 grant: None."""
        if kind == "human":
            return self.human
        if kind == "human_remote":
            return self.human_remote
        return None

    @property
    def any(self) -> bool:
        return self.human is not None or self.human_remote is not None


def load_trust_anchors(
    trust_dir: Path = TRUST_DIR, *, required_uid: int = REQUIRED_UID
) -> TrustAnchors:
    """Load root-protected anchors. Never raises; problems become notes."""
    notes: list[str] = []
    try:
        if not os.path.lexists(trust_dir):
            return TrustAnchors(notes=(f"trust_anchors_absent: {trust_dir} missing",))
        problem = check_owner_and_mode(trust_dir, required_uid, "directory")
        if problem:
            return TrustAnchors(notes=(f"trust_anchors_unprotected: {problem}",))
    except OSError as exc:
        return TrustAnchors(notes=(f"trust_anchors_unreadable: {exc}",))

    keys: dict[str, ec.EllipticCurvePublicKey] = {}
    for kind, name in _ANCHOR_FILES.items():
        path = trust_dir / name
        try:
            if not os.path.lexists(path):
                continue
            problem = check_owner_and_mode(path, required_uid, "file")
            if problem:
                notes.append(f"trust_anchor_unprotected: {problem}")
                continue
            keys[kind] = load_public_key_pem(path.read_bytes())
        except (OSError, ValueError) as exc:
            notes.append(f"trust_anchor_invalid: {path}: {exc}")
    return TrustAnchors(
        human=keys.get("human"), human_remote=keys.get("human_remote"), notes=tuple(notes)
    )


def verify_decision(decision: Decision, anchors: TrustAnchors) -> None:
    """Section 5.5: verify only against the key bound to the signer kind.

    Raises SignatureError. Supervisor decisions always fail until P3 grants
    exist.
    """
    key = anchors.key_for(decision.signer_kind)
    if key is None:
        raise SignatureError(f"no trust anchor for signer kind {decision.signer_kind!r}")
    if decision.signer_kid != kid_for(key):
        raise SignatureError("signer.kid does not match the trust anchor for its kind")
    verify_signature(decision.payload, decision.signature, key)
