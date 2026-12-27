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
# A quoted value may hold spaces; `\\"` is a quote inside JSON inside a string.
_VALUE = r"""(?:\\"(?:(?!\\").)*(?:\\")?|"(?:[^"\\]|\\.)*"?|'[^']*'?|\S+)"""
_SENSITIVE_KEY = re.compile(rf"(?:.*[_-])?{_NAME}", re.IGNORECASE)

_SENSITIVE_PATTERNS = [
    # name=value, name: value, "name": "value"
    re.compile(rf"""({_NAME}(?:\\?["'])?\s*[=:]\s*){_VALUE}""", re.IGNORECASE),
    # name value (`--api-key VALUE`)
    re.compile(
        rf"((?:api[_-]?key|aws_secret\w*|aws_session_token)\s+)(?![=:\s]){_VALUE}", re.IGNORECASE
    ),
    re.compile(rf"(--(?:[\w-]*-)?{_NAME}\s+)(?!-){_VALUE}", re.IGNORECASE),
    re.compile(r"(Bearer\s+)(\S+)", re.IGNORECASE),
    re.compile(r"(sk-ant-\S{4})\S+", re.IGNORECASE),
    re.compile(r"(xoxb-\S{4})\S+", re.IGNORECASE),
    # GitHub PATs
    re.compile(r"(ghp_)\S+", re.IGNORECASE),
    re.compile(r"(github_pat_)\S+", re.IGNORECASE),
    # URL-embedded credentials (user:password@host) — @ preserved via lookahead
    re.compile(r"(://[^:@]+:)\S+(?=@)", re.IGNORECASE),
]


def sanitize_value(value: Any) -> Any:
    """Recursively mask sensitive patterns in a value."""
    if isinstance(value, str):
        masked = value
        for pattern in _SENSITIVE_PATTERNS:
            masked = pattern.sub(lambda m: m.group(1) + "***REDACTED***", masked)
        return masked
    elif isinstance(value, dict):
        return {
            k: "***REDACTED***"
            if isinstance(k, str) and isinstance(v, str) and v and _SENSITIVE_KEY.fullmatch(k)
            else sanitize_value(v)
            for k, v in value.items()
        }
    elif isinstance(value, list | tuple):
        sanitized = [sanitize_value(item) for item in value]
        return type(value)(sanitized)
    return value
