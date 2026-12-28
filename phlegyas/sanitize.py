"""
Shared sanitization utilities for masking sensitive values.

Used by both approver_mcp (audit logging) and file_queue (input summaries).
Extracted to avoid circular imports between these modules.
"""

import re
from typing import Any

# Patterns for masking sensitive values
_NAME = (
    r"(?:password|passwd|(?:aws_)?secret(?:_access)?(?:[_-]?key)?|(?:private|access)[_-]?key"
    r"|api[_-]?key|token)"
)
# A quoted value may hold spaces, but only up to its closing quote and never across
# anything that could start another command: a reader of the log must still see that
# command. Otherwise one word is masked. `\\"` is a quote inside JSON inside a string.
_IN_QUOTES = r"""[^"'\\;&|<>`\n$]|\$(?!\()"""
_VALUE = (
    rf"""(?:\\"(?:{_IN_QUOTES}|')*\\"|"(?:{_IN_QUOTES}|'|\\[^;&|<>`\n$])*\""""
    rf"""|'(?:{_IN_QUOTES}|"|\\)*'|\S+)"""
)
_SENSITIVE_KEY = re.compile(rf"(?:.*[_-])?{_NAME}", re.IGNORECASE)

_SENSITIVE_PATTERNS = [
    # name=value, name: value, "name": "value"
    re.compile(rf"""({_NAME}(?:\\?["'])?\s*[=:]\s*){_VALUE}""", re.IGNORECASE),
    # name value (`--api-key VALUE`)
    re.compile(
        rf"((?:api[_-]?key|aws_secret\w*|aws_session_token)\s+)(?![=:\s]){_VALUE}", re.IGNORECASE
    ),
    re.compile(rf"((?<![\w-])--(?:[\w-]*-)?{_NAME}\s+)(?!-){_VALUE}", re.IGNORECASE),
    re.compile(r"(Bearer\s+)(\S+)", re.IGNORECASE),
    re.compile(r"(sk-ant-\S{4})\S+", re.IGNORECASE),
    re.compile(r"(xoxb-\S{4})\S+", re.IGNORECASE),
    # GitHub PATs
    re.compile(r"(ghp_)\S+", re.IGNORECASE),
    re.compile(r"(github_pat_)\S+", re.IGNORECASE),
    # URL-embedded credentials (user:password@host) — @ preserved via lookahead
    re.compile(r"(://[^:@]+:)\S+(?=@)", re.IGNORECASE),
]


_MASK = "***REDACTED***"
# What a masked part must not hold if someone is to approve the call: it could be a command.
_MAY_BE_CODE = re.compile(r"[;&|<>`()\n]")


def sanitize_value(value: Any) -> Any:
    """Recursively mask sensitive patterns in a value."""
    return _mask(value, [])


def mask_for_approval(value: Any) -> tuple[Any, bool, bool]:
    """Mask a call before it goes to a person elsewhere (Slack, or any other channel).

    Returns the masked value, whether anything was masked, and whether a masked part may be
    code. Masking can take more than the secret (``TOKEN=$(some-command)``), and nobody should
    approve a command they can't see: don't offer approval when the last one is true.
    """
    removed: list[str] = []
    masked = _mask(value, removed)
    return masked, bool(removed), any(_MAY_BE_CODE.search(part) for part in removed)


def _mask(value: Any, removed: list[str]) -> Any:
    """Mask ``value``, adding each part taken out to ``removed``."""
    if isinstance(value, str):

        def hide(m: re.Match[str]) -> str:
            removed.append(m.group(0)[len(m.group(1)) :])
            return m.group(1) + _MASK

        for pattern in _SENSITIVE_PATTERNS:
            value = pattern.sub(hide, value)
        return value
    if isinstance(value, dict):
        out = {}
        for k, v in value.items():
            if isinstance(k, str) and isinstance(v, str) and v and _SENSITIVE_KEY.fullmatch(k):
                removed.append(v)
                out[k] = _MASK
            else:
                out[k] = _mask(v, removed)
        return out
    if isinstance(value, list | tuple):
        return type(value)([_mask(item, removed) for item in value])
    return value
