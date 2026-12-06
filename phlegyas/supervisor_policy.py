"""
Supervisor Delegation Policy

Enforces constraints on supervisor agent approvals to prevent
unsafe delegation patterns.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from phlegyas.risk import effective_category, rank

if TYPE_CHECKING:
    from phlegyas.approver_mcp import PendingApproval


@dataclass
class PolicyViolation:
    """Represents a policy constraint violation."""

    code: str  # "tier1_override", "critical_override", "low_confidence", "self_approval", "workflow_mismatch"
    message: str


class SupervisorDelegationPolicy:
    """
    Enforces delegation constraints for supervisor_approve.

    Validation order (fail-fast):
    1. workflow_id match
    2. Tier 1 block
    3. Critical is never delegable (approve only)
    4. Confidence floor, when a confidence exists (approve only)
    5. Self-approval guard

    Risk is judged by the effective category (unclassified counts as
    high_risk). Before delegation grants exist (P3) supervisors may approve up
    to SUPERVISOR_CEILING. A missing confidence is not invented, and requests
    without one cannot be approved by a supervisor.
    """

    BLOCKED_TIERS = {"tier1_dangerous"}
    MIN_CONFIDENCE = 0.3
    SUPERVISOR_CEILING = "high_risk"

    def validate(
        self,
        pending: PendingApproval,
        supervisor_id: str,
        workflow_id: str,
        decision: str,
    ) -> PolicyViolation | None:
        """Return None if valid, PolicyViolation if constraint violated."""

        # 1. workflow_id match
        if pending.workflow_id is None or pending.workflow_id != workflow_id:
            return PolicyViolation(
                code="workflow_mismatch",
                message=f"Workflow ID mismatch: supervisor provided '{workflow_id}', "
                f"pending has '{pending.workflow_id}'",
            )

        # 2. Tier 1 block
        if pending.tier in self.BLOCKED_TIERS:
            return PolicyViolation(
                code="tier1_override",
                message=f"Cannot override {pending.tier} decisions — these require human review",
            )

        # 3. Category ceiling (only for "approve" decision)
        if decision == "approve":
            category = effective_category(
                getattr(pending, "category", None), getattr(pending, "category_source", None)
            )
            if rank(category) > rank(self.SUPERVISOR_CEILING):
                return PolicyViolation(
                    code="critical_override",
                    message=f"Cannot delegate approval of {category} operations",
                )

        # 4. Confidence floor (only for "approve"). A missing confidence means no
        # AI evaluation ran (e.g. hook requests): unclassified work escalates to
        # the human rather than being delegated.
        if decision == "approve":
            if pending.confidence is None or pending.confidence < self.MIN_CONFIDENCE:
                return PolicyViolation(
                    code="low_confidence",
                    message=f"Cannot approve with confidence {pending.confidence} "
                    f"(minimum: {self.MIN_CONFIDENCE})",
                )

        # 5. Self-approval guard
        if supervisor_id == pending.agent_id:
            return PolicyViolation(
                code="self_approval",
                message=f"Supervisor '{supervisor_id}' cannot approve its own requests",
            )

        return None
