"""RFC 8785 canonicalization, driven by the shared protocol vectors."""

import json
import struct
from pathlib import Path

import pytest

from phlegyas.jcs import CanonicalizationError, canonicalize

VECTORS = json.loads(
    (Path(__file__).parent.parent / "protocol" / "vectors" / "jcs.json").read_text("utf-8")
)


def _parse(text: str):
    # Accept NaN/Infinity and big ints so the canonicalizer is what rejects them.
    return json.loads(text)


@pytest.mark.parametrize("case", VECTORS["numbers"], ids=lambda c: c["bits"])
def test_number_rendering(case):
    value = struct.unpack(">d", bytes.fromhex(case["bits"]))[0]
    assert canonicalize(value) == case["expected"]


@pytest.mark.parametrize("case", VECTORS["documents"], ids=lambda c: c["name"])
def test_document(case):
    assert canonicalize(_parse(case["input"])) == case["expected"]


@pytest.mark.parametrize("case", VECTORS["reject"], ids=lambda c: c["name"])
def test_reject(case):
    with pytest.raises(CanonicalizationError):
        canonicalize(_parse(case["input"]))


def test_bool_is_not_rendered_as_integer():
    assert canonicalize([True, False, 1, 0]) == "[true,false,1,0]"


def test_integral_float_renders_without_fraction():
    assert canonicalize([1.0, -0.0, 2.5]) == "[1,0,2.5]"


def test_tuples_are_arrays():
    assert canonicalize({"a": (1, "x")}) == '{"a":[1,"x"]}'


@pytest.mark.parametrize("bad", [{1: "x"}, {"a": {1, 2}}, {"a": b"bytes"}, {"a": object()}])
def test_unsupported_types_are_rejected(bad):
    with pytest.raises(CanonicalizationError):
        canonicalize(bad)


def test_lone_surrogate_in_key_is_rejected():
    with pytest.raises(CanonicalizationError):
        canonicalize({"\udc00": 1})
