"""
S1: real risk labels.

Unknown, missing or fallback labels count as high_risk and are displayed as
UNCLASSIFIED. No hardcoded moderate_risk, no fake confidence=0.5. A label read
back from the queue file is never trusted.
"""

import json
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from phlegyas.risk import UNCLASSIFIED, CategorySource, display_category, effective_category
from phlegyas.tier3_ai import Category

pytestmark = pytest.mark.unit


# ---------------------------------------------------------------------------
# risk.py
# ---------------------------------------------------------------------------


class TestEffectiveCategory:
    @pytest.mark.parametrize(
        ("category", "source", "expected"),
        [
            ("benign", "ai", Category.BENIGN),
            ("moderate_risk", "rule", Category.MODERATE_RISK),
            ("critical", "ai", Category.CRITICAL),
            ("benign", "fallback", Category.HIGH_RISK),
            ("moderate_risk", "fallback", Category.HIGH_RISK),
            ("critical", "fallback", Category.CRITICAL),  # never lowered
            (None, "none", Category.HIGH_RISK),
            ("benign", "none", Category.HIGH_RISK),
            ("bogus", "ai", Category.HIGH_RISK),
            ("benign", "bogus-source", Category.HIGH_RISK),
            (None, None, Category.HIGH_RISK),
        ],
    )
    def test_effective_category(self, category, source, expected):
        assert effective_category(category, source) == expected


class TestDisplayCategory:
    @pytest.mark.parametrize(
        ("category", "source", "expected"),
        [
            ("benign", "ai", "benign"),
            ("high_risk", "rule", "high_risk"),
            ("benign", "fallback", UNCLASSIFIED),
            (None, "none", UNCLASSIFIED),
            ("bogus", "ai", UNCLASSIFIED),
        ],
    )
    def test_display_category(self, category, source, expected):
        assert display_category(category, source) == expected

    def test_unclassified_label(self):
        assert UNCLASSIFIED == "UNCLASSIFIED"


# ---------------------------------------------------------------------------
# Tier 3 fallbacks
# ---------------------------------------------------------------------------


@pytest.fixture
def evaluator(mock_env_vars):
    from phlegyas.tier3_ai import AIEvaluator

    ev = AIEvaluator()
    yield ev
    ev.close()


class TestTier3Fallbacks:
    def test_normal_result_is_ai_sourced(self):
        from phlegyas.tier3_ai import EvaluationResult

        r = EvaluationResult(decision="approve", category="benign", reasoning="ok", confidence=0.9)
        assert r.category_source == CategorySource.AI

    def test_no_tool_use_block_is_fallback(self, evaluator):
        response = SimpleNamespace(content=[SimpleNamespace(type="text", text="hi")])
        r = evaluator._parse_tool_use_response(response)
        assert r.category_source == CategorySource.FALLBACK
        assert r.category != Category.MODERATE_RISK
        assert effective_category(r.category, r.category_source) == Category.HIGH_RISK

    def test_malformed_tool_use_is_fallback(self, evaluator):
        block = SimpleNamespace(type="tool_use", name="security_evaluation", input={"x": 1})
        r = evaluator._parse_tool_use_response(SimpleNamespace(content=[block]))
        assert r.category_source == CategorySource.FALLBACK
        assert r.category != Category.MODERATE_RISK

    @pytest.mark.asyncio
    async def test_api_failure_is_fallback(self, evaluator):
        with patch.object(evaluator, "client") as client:
            client.messages.create.side_effect = RuntimeError("401")
            _decision, r = await evaluator.evaluate("Bash", {"command": "npm install x"})
        assert r.category_source == CategorySource.FALLBACK
        assert display_category(r.category, r.category_source) == UNCLASSIFIED


# ---------------------------------------------------------------------------
# Hook path
# ---------------------------------------------------------------------------


class TestHookPendingLabels:
    def _config(self, queue_dir):
        from phlegyas.hook_blocking import BlockingConfig

        return BlockingConfig(queue_dir=queue_dir)

    def test_hook_pending_is_unclassified_with_no_fake_confidence(self, tmp_path):
        from phlegyas.hook_blocking import create_pending_approval

        rid = create_pending_approval("Bash", {"command": "make deploy"}, self._config(tmp_path))
        data = json.loads((tmp_path / f"{rid}.json").read_text())
        assert data["confidence"] is None
        assert data["category"] is None
        assert data["category_source"] == "none"
        assert data["display_category"] == UNCLASSIFIED

    def test_escalation_does_not_label_moderate_risk(self, tmp_path):
        from phlegyas.hook_blocking import notify_human_escalation

        service = MagicMock()

        async def _notify(**kwargs):
            service.calls.append(kwargs)

        service.calls = []
        service.notify_pending = _notify
        with patch("phlegyas.slack.SlackApprovalService") as cls:
            cls.is_available.return_value = True
            cls.return_value = service
            notify_human_escalation("rid", "Bash", "make deploy", self._config(tmp_path))
        assert service.calls, "expected a Slack notification"
        assert service.calls[0]["category"] == Category.HIGH_RISK


# ---------------------------------------------------------------------------
# Queue file is never trusted for labels
# ---------------------------------------------------------------------------


class TestFileLabelsUntrusted:
    def _write(self, queue_dir, **overrides):
        from phlegyas.file_queue import FileQueueWriter

        queue_dir.mkdir(parents=True, exist_ok=True)
        data = {
            "schema_version": 2,
            "request_id": "req-1",
            "tool_name": "Bash",
            "input_summary": "make deploy",
            "reason": "x",
            "confidence": None,
            "workflow_id": "wf-1",
            "agent_id": "agent-1",
            "status": "pending",
        }
        data.update(overrides)
        (queue_dir / "req-1.json").write_text(json.dumps(data))
        return FileQueueWriter(queue_dir=queue_dir)

    def test_missing_confidence_stays_none(self, tmp_path):
        from phlegyas.approver_mcp import _load_pending_from_file

        pending = _load_pending_from_file("req-1", self._write(tmp_path))
        assert pending.confidence is None

    def test_tampered_category_in_file_is_ignored(self, tmp_path):
        from phlegyas.approver_mcp import _load_pending_from_file

        writer = self._write(
            tmp_path, category="benign", category_source="ai", display_category="benign"
        )
        pending = _load_pending_from_file("req-1", writer)
        assert pending.category_source == CategorySource.NONE
        assert pending.effective_category == Category.HIGH_RISK


# ---------------------------------------------------------------------------
# Supervisor policy uses honest labels
# ---------------------------------------------------------------------------


class TestSupervisorPolicyLabels:
    def _pending(self, **kw):
        from phlegyas.approver_mcp import PendingApproval

        base = {
            "request_id": "r",
            "tool_name": "Bash",
            "tier": "tier3_needs_human",
            "workflow_id": "wf",
            "agent_id": "worker",
        }
        base.update(kw)
        return PendingApproval(**base)

    def _validate(self, pending):
        from phlegyas.supervisor_policy import SupervisorDelegationPolicy

        return SupervisorDelegationPolicy().validate(pending, "sup", "wf", "approve")

    def test_unclassified_without_confidence_escalates_to_human(self):
        # No AI evaluation ran, so there is nothing to delegate on.
        v = self._validate(self._pending(confidence=None))
        assert v is not None and v.code == "low_confidence"

    def test_ai_classified_high_risk_is_approvable_pre_grants(self):
        # Pre-P3 supervisor ceiling is high_risk.
        pending = self._pending(confidence=0.9, category="high_risk", category_source="ai")
        assert self._validate(pending) is None

    def test_known_low_confidence_still_rejected(self):
        v = self._validate(
            self._pending(confidence=0.1, category="moderate_risk", category_source="ai")
        )
        assert v is not None and v.code == "low_confidence"

    def test_critical_is_never_delegable(self):
        v = self._validate(self._pending(confidence=0.9, category="critical", category_source="ai"))
        assert v is not None and v.code == "critical_override"
