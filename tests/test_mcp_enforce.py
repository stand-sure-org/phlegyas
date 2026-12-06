"""MCP approval tools under require_signed_decisions=enforce (DESIGN section 5.8)."""

import json

import pytest

from phlegyas.approver_mcp import PendingApproval, call_tool, pending_approvals, resolved_approvals


@pytest.fixture(autouse=True)
def _clear_stores():
    pending_approvals.clear()
    resolved_approvals.clear()
    yield
    pending_approvals.clear()
    resolved_approvals.clear()


@pytest.fixture
def enforce(monkeypatch):
    # Env may raise the level (tighten-only); POLICY_PATH is isolated in conftest.
    monkeypatch.setenv("PHLEGYAS_REQUIRE_SIGNED_DECISIONS", "enforce")


def _pending(request_id="req-1"):
    pending_approvals[request_id] = PendingApproval(
        request_id=request_id,
        tool_name="Bash",
        input_data={"command": "npm install x"},
        reason="Needs review",
        confidence=0.65,
        tier="tier3_needs_human",
        workflow_id="wf-1",
        agent_id="agent-1",
    )


async def _call(tool, **arguments):
    result = await call_tool(tool, arguments)
    return json.loads(result[0].text)


@pytest.mark.asyncio
async def test_submit_approve_requires_a_signed_decision(enforce):
    _pending()
    response = await _call("submit_approval", request_id="req-1", decision="approve")
    assert response["success"] is False
    assert response["error"] == "signed_decision_required"
    assert "req-1" in pending_approvals  # still pending


@pytest.mark.asyncio
async def test_submit_deny_still_works(enforce):
    _pending()
    response = await _call("submit_approval", request_id="req-1", decision="deny")
    assert response["success"] is True
    assert "req-1" not in pending_approvals


@pytest.mark.asyncio
async def test_supervisor_approve_requires_a_signed_decision(enforce):
    _pending()
    response = await _call(
        "supervisor_approve",
        request_id="req-1",
        decision="approve",
        supervisor_id="sup-1",
        workflow_id="wf-1",
    )
    assert response["success"] is False
    assert response["error"] == "signed_decision_required"
    assert "req-1" in pending_approvals


@pytest.mark.asyncio
@pytest.mark.parametrize("decision", ["deny", "escalate_to_human"])
async def test_supervisor_deny_and_escalate_still_work(enforce, decision):
    _pending()
    response = await _call(
        "supervisor_approve",
        request_id="req-1",
        decision=decision,
        supervisor_id="sup-1",
        workflow_id="wf-1",
    )
    assert response["success"] is True


@pytest.mark.asyncio
async def test_approve_still_works_in_warn_mode():
    _pending()
    response = await _call("submit_approval", request_id="req-1", decision="approve")
    assert response["success"] is True
