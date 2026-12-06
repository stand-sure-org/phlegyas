"""Signed decision contract (DESIGN section 5), driven by protocol vectors."""

from __future__ import annotations

import base64
import json
import os
from pathlib import Path

import pytest

from phlegyas.signing import (
    DecisionFormatError,
    SignatureError,
    TrustAnchors,
    kid_for,
    load_public_key_pem,
    load_trust_anchors,
    op_hash,
    operation_c14n,
    parse_decision,
    signing_payload,
    verify_decision,
    verify_signature,
)
from tests.signing_helpers import decision_record, high_s, make_key, public_pem, sign_payload

VECTORS = json.loads(
    (Path(__file__).parent.parent / "protocol" / "vectors" / "signing.json").read_text("utf-8")
)
ANCHORS = TrustAnchors(
    human=load_public_key_pem(VECTORS["verify"]["anchors"]["human"].encode()),
    human_remote=load_public_key_pem(VECTORS["verify"]["anchors"]["human_remote"].encode()),
)
UID = os.getuid()


# --- vectors ---------------------------------------------------------------


@pytest.mark.parametrize("case", VECTORS["op_hash"], ids=lambda c: c["operation"]["tool_name"])
def test_op_hash_vectors(case):
    assert operation_c14n(case["operation"]) == case["operation_c14n"]
    assert op_hash(case["operation"]) == case["op_hash"]


@pytest.mark.parametrize("case", VECTORS["payloads"], ids=lambda c: c["name"])
def test_payload_vectors(case):
    assert signing_payload(case["record"]).decode("utf-8") == case["payload"]


@pytest.mark.parametrize("case", VECTORS["format_rejects"], ids=lambda c: c["name"])
def test_format_reject_vectors(case):
    with pytest.raises(DecisionFormatError):
        parse_decision(case["record"])


@pytest.mark.parametrize("case", VECTORS["verify"]["cases"], ids=lambda c: c["name"])
def test_verify_vectors(case):
    decision = parse_decision(case["record"])
    if case["valid"]:
        verify_decision(decision, ANCHORS)
    else:
        with pytest.raises(SignatureError):
            verify_decision(decision, ANCHORS)


# --- round trip with throwaway keys ---------------------------------------


@pytest.fixture
def human():
    return make_key()


def _record(key, **kw):
    kw.setdefault("request_id", "req-1")
    kw.setdefault("op_hash", op_hash({"tool_name": "Bash", "input": {"command": "ls"}}))
    return decision_record(key=key, **kw)


def test_round_trip(human):
    decision = parse_decision(_record(human, reason="ok", evidence={"a": "b"}))
    verify_decision(decision, TrustAnchors(human=human.public_key()))
    assert decision.decision == "approve"
    assert decision.decided_at.tzinfo is not None


def test_each_signed_field_is_covered(human):
    anchors = TrustAnchors(human=human.public_key())
    original = _record(human, reason="ok", evidence={"a": "b"}, grant_id="g-1")
    changes = {
        "request_id": "req-2",
        "op_hash": "sha256:" + "0" * 64,
        "decision": "deny",
        "decided_at": "2030-01-01T00:00:00Z",
        "grant_id": "g-2",
        "reason": "changed",
        "evidence": {"a": "c"},
    }
    for name, value in changes.items():
        tampered = dict(original, **{name: value})
        with pytest.raises(SignatureError):
            verify_decision(parse_decision(tampered), anchors)


def test_high_s_is_rejected_even_though_mathematically_valid(human):
    payload = b"phlegyas-decision-v1\nx"
    signature = sign_payload(payload, human)
    verify_signature(payload, signature, human.public_key())
    with pytest.raises(SignatureError, match="high-S"):
        verify_signature(payload, high_s(signature), human.public_key())


@pytest.mark.parametrize("sig", [b"", b"\x30\x00", b"not der at all", b"\x30" + b"\x00" * 100])
def test_garbage_signatures_are_rejected(sig, human):
    with pytest.raises(SignatureError):
        verify_signature(b"x", sig, human.public_key())


def test_human_remote_does_not_verify_against_human_key(human):
    record = _record(human, kind="human_remote")
    with pytest.raises(SignatureError):
        verify_decision(parse_decision(record), TrustAnchors(human=human.public_key()))


def test_supervisor_never_verifies_before_grants(human):
    record = _record(human, kind="supervisor")
    anchors = TrustAnchors(human=human.public_key(), human_remote=human.public_key())
    with pytest.raises(SignatureError):
        verify_decision(parse_decision(record), anchors)


def test_kid_format(human):
    kid = kid_for(human.public_key())
    assert kid.startswith("p256:") and len(kid) == 5 + 32


@pytest.mark.parametrize("sig", ["!!!", "QUJD\n", 5, None, "A" * 1000])
def test_bad_sig_text_is_a_format_error(sig, human):
    record = _record(human)
    record["sig"] = sig
    with pytest.raises(DecisionFormatError):
        parse_decision(record)


def test_non_object_record_is_a_format_error():
    with pytest.raises(DecisionFormatError):
        parse_decision(["not", "a", "record"])


def test_true_is_not_version_one(human):
    record = _record(human)
    record["v"] = True
    with pytest.raises(DecisionFormatError):
        parse_decision(record)


# --- trust anchors ----------------------------------------------------------


def _install(tmp_path, **files):
    trust = tmp_path / "trust"
    trust.mkdir(mode=0o755)
    for name, data in files.items():
        path = trust / name
        path.write_bytes(data)
        path.chmod(0o644)
    return trust


def test_anchors_load_when_protected(tmp_path, human):
    relay = make_key()
    trust = _install(tmp_path, **{"human.pub": public_pem(human), "relay.pub": public_pem(relay)})
    anchors = load_trust_anchors(trust, required_uid=UID)
    assert kid_for(anchors.human) == kid_for(human.public_key())
    assert kid_for(anchors.human_remote) == kid_for(relay.public_key())
    assert anchors.any and anchors.notes == ()


def test_missing_dir_means_no_anchors(tmp_path):
    anchors = load_trust_anchors(tmp_path / "nope", required_uid=UID)
    assert not anchors.any
    assert "trust_anchors_absent" in anchors.notes[0]


def test_wrong_owner_means_no_anchors(tmp_path, human):
    trust = _install(tmp_path, **{"human.pub": public_pem(human)})
    anchors = load_trust_anchors(trust, required_uid=UID + 1)
    assert not anchors.any
    assert "unprotected" in anchors.notes[0]


def test_group_writable_anchor_is_skipped(tmp_path, human):
    trust = _install(tmp_path, **{"human.pub": public_pem(human)})
    (trust / "human.pub").chmod(0o664)
    anchors = load_trust_anchors(trust, required_uid=UID)
    assert anchors.human is None
    assert "unprotected" in anchors.notes[0]


def test_symlinked_anchor_is_skipped(tmp_path, human):
    trust = _install(tmp_path)
    real = tmp_path / "real.pub"
    real.write_bytes(public_pem(human))
    (trust / "human.pub").symlink_to(real)
    assert load_trust_anchors(trust, required_uid=UID).human is None


def test_non_p256_anchor_is_rejected(tmp_path):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    p384 = ec.generate_private_key(ec.SECP384R1()).public_key()
    pem = p384.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    trust = _install(tmp_path, **{"human.pub": pem})
    anchors = load_trust_anchors(trust, required_uid=UID)
    assert anchors.human is None
    assert "invalid" in anchors.notes[0]


def test_vectors_contain_no_private_keys():
    text = (Path(__file__).parent.parent / "protocol" / "vectors" / "signing.json").read_text()
    assert "PRIVATE" not in text
    for case in VECTORS["verify"]["cases"]:
        base64.b64decode(case["record"]["sig"], validate=True)
