"""
Risk labels used for policy decisions (DESIGN v1.2 section 6).

A category only counts if something real produced it: an AI evaluation
(``ai``) or a deterministic rule (``rule``). Anything else (an AI failure
``fallback``, or no classification at all ``none``) counts as at least
``high_risk`` and is displayed as ``UNCLASSIFIED``.

Callers must compute these from values they hold in memory. Labels read back
from the queue file are untrusted and are treated as ``none``.
"""

from __future__ import annotations

from enum import StrEnum
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from phlegyas.tier3_ai import Category

UNCLASSIFIED = "UNCLASSIFIED"


class CategorySource(StrEnum):
    """Where a risk category came from."""

    AI = "ai"
    RULE = "rule"
    FALLBACK = "fallback"
    NONE = "none"


_TRUSTED_SOURCES = {CategorySource.AI.value, CategorySource.RULE.value}

# Ordered lowest to highest risk.
_RANK = {"benign": 0, "moderate_risk": 1, "high_risk": 2, "critical": 3}


def _valid(category: object) -> str | None:
    value = str(category) if category is not None else None
    return value if value in _RANK else None


def _trusted(source: object) -> bool:
    return source is not None and str(source) in _TRUSTED_SOURCES


def effective_category(category: object, source: object) -> Category:
    """Category to use for policy.

    Trusted source and valid category: the category itself. Otherwise at
    least ``high_risk``; an untrusted ``critical`` is never lowered.
    """
    from phlegyas.tier3_ai import Category

    value = _valid(category)
    if value is not None and _trusted(source):
        return Category(value)
    if value is not None and _RANK[value] > _RANK["high_risk"]:
        return Category(value)
    return Category.HIGH_RISK


def display_category(category: object, source: object) -> str:
    """Label to show a human: the category, or UNCLASSIFIED."""
    value = _valid(category)
    if value is not None and _trusted(source):
        return value
    return UNCLASSIFIED


def rank(category: object) -> int:
    """Numeric rank of a category (unknown counts as high_risk)."""
    value = _valid(category)
    return _RANK[value] if value is not None else _RANK["high_risk"]
