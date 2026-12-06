"""
RFC 8785 JSON Canonicalization Scheme (JCS).

Python is the only canonicalizer in phlegyas (DESIGN section 5.1): it writes
the exact bytes into the pending record as ``operation_c14n`` so other
languages hash and display them without canonicalizing.

Rules implemented:

* object keys sorted by their UTF-16 code units;
* no insignificant whitespace;
* strings escaped as ECMAScript ``JSON.stringify`` does: only ``"``, ``\\``
  and control characters; ``/`` and non-ASCII stay literal;
* numbers rendered as ECMAScript ``Number.prototype.toString``.

Values that cannot be represented faithfully are rejected rather than
silently changed, so a hash never covers something different from what the
caller holds: NaN and the infinities, integers outside +/-2**53 (they would
lose precision as IEEE doubles), lone surrogates, non-string keys and
non-JSON types.
"""

from __future__ import annotations

import math
from typing import Any

MAX_SAFE_INTEGER = 2**53


class CanonicalizationError(ValueError):
    """The value cannot be canonicalized without changing its meaning."""


_ESCAPES = {
    '"': '\\"',
    "\\": "\\\\",
    "\b": "\\b",
    "\f": "\\f",
    "\n": "\\n",
    "\r": "\\r",
    "\t": "\\t",
}


def canonicalize(value: Any) -> str:
    """Return the RFC 8785 canonical JSON text of `value`."""
    parts: list[str] = []
    _write(value, parts)
    return "".join(parts)


def canonical_bytes(value: Any) -> bytes:
    """Canonical JSON as UTF-8 bytes (what gets hashed)."""
    return canonicalize(value).encode("utf-8")


def _write(value: Any, out: list[str]) -> None:
    # bool before int: bool is a subclass of int.
    if value is None:
        out.append("null")
    elif value is True:
        out.append("true")
    elif value is False:
        out.append("false")
    elif isinstance(value, int):
        if abs(value) > MAX_SAFE_INTEGER:
            raise CanonicalizationError(f"integer {value} is outside +/-2**53")
        out.append(str(value))
    elif isinstance(value, float):
        out.append(_number(value))
    elif isinstance(value, str):
        out.append(_string(value))
    elif isinstance(value, list | tuple):
        out.append("[")
        for index, item in enumerate(value):
            if index:
                out.append(",")
            _write(item, out)
        out.append("]")
    elif isinstance(value, dict):
        for key in value:
            if not isinstance(key, str):
                raise CanonicalizationError(f"object key {key!r} is not a string")
        out.append("{")
        for index, key in enumerate(sorted(value, key=_utf16_units)):
            if index:
                out.append(",")
            out.append(_string(key))
            out.append(":")
            _write(value[key], out)
        out.append("}")
    else:
        raise CanonicalizationError(f"unsupported type {type(value).__name__}")


def _utf16_units(key: str) -> bytes:
    try:
        return key.encode("utf-16-be")
    except UnicodeEncodeError as exc:
        raise CanonicalizationError("lone surrogate in object key") from exc


def _string(text: str) -> str:
    try:
        text.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise CanonicalizationError("lone surrogate in string") from exc
    chunks = ['"']
    for char in text:
        if char in _ESCAPES:
            chunks.append(_ESCAPES[char])
        elif char < " ":
            chunks.append(f"\\u{ord(char):04x}")
        else:
            chunks.append(char)
    chunks.append('"')
    return "".join(chunks)


def _number(value: float) -> str:
    """ECMAScript Number.prototype.toString for a finite double."""
    if math.isnan(value) or math.isinf(value):
        raise CanonicalizationError("NaN and Infinity are not JSON")
    if value == 0:
        return "0"  # also -0
    sign = "-" if value < 0 else ""

    # repr() gives the shortest round-tripping digits, as ECMAScript does;
    # only the layout differs. Reduce it to digits d and exponent n such
    # that value = 0.d * 10**n.
    mantissa, _, exp = repr(abs(value)).partition("e")
    point = mantissa.find(".")
    if point < 0:
        point = len(mantissa)
    digits = mantissa.replace(".", "")
    stripped = digits.lstrip("0")
    point -= len(digits) - len(stripped)
    digits = stripped.rstrip("0")
    n = point + (int(exp) if exp else 0)
    k = len(digits)

    if k <= n <= 21:
        body = digits + "0" * (n - k)
    elif 0 < n <= 21:
        body = digits[:n] + "." + digits[n:]
    elif -6 < n <= 0:
        body = "0." + "0" * (-n) + digits
    else:
        e = n - 1
        body = digits[0] + ("." + digits[1:] if k > 1 else "")
        body += "e" + ("+" if e > 0 else "-") + str(abs(e))
    return sign + body
