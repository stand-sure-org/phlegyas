"""NudgeHound recall: approval nudges carry the request id; answering it sends the dog away."""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime, timedelta

import pytest

from phlegyas import nudgehound
from phlegyas.approver_mcp import (
    PendingApproval,
    call_tool,
    cleanup_expired_pending,
    handle_submit_approval,
    pending_approvals,
    resolved_approvals,
)


def _bodies(folder):
    return [json.loads(p.read_text()) for p in sorted(folder.iterdir())]


def test_approval_nudge_carries_the_request_id(tmp_path) -> None:
    rid = "0f3c2a9e-1111-2222-3333-444455556666"
    nudgehound.approval_waiting("Bash", rid, env={nudgehound.ENV: str(tmp_path)})
    (body,) = _bodies(tmp_path)
    assert body["id"] == rid and body["message"].startswith("phlegyas approval 0f3c2a9e")


def test_id_is_sanitised_trimmed_and_capped(tmp_path) -> None:
    nudgehound.nudge("attention", "x", env={nudgehound.ENV: str(tmp_path)}, id=" a\nb" + "c" * 99)
    (body,) = _bodies(tmp_path)
    assert body["id"] == ("ab" + "c" * 99)[: nudgehound.MAX_ID]
    assert nudgehound.MAX_ID == 64


def test_blank_id_is_left_out(tmp_path) -> None:
    nudgehound.nudge("attention", "x", env={nudgehound.ENV: str(tmp_path)}, id="  ")
    assert "id" not in _bodies(tmp_path)[0]


def test_recall_writes_one_recall_file(tmp_path) -> None:
    assert nudgehound.approval_answered("req-7f3", env={nudgehound.ENV: str(tmp_path)})
    (only,) = sorted(tmp_path.iterdir())
    assert only.suffix == ".json" and only.stat().st_mode & 0o777 == 0o600
    assert json.loads(only.read_text()) == {"recall": "req-7f3"}


def test_recall_uses_the_same_id_as_the_nudge(tmp_path) -> None:
    rid = "r" * 80
    env = {nudgehound.ENV: str(tmp_path)}
    nudgehound.approval_waiting("Bash", rid, env=env)
    nudgehound.approval_answered(rid, env=env)
    ids = {b.get("id") or b.get("recall") for b in _bodies(tmp_path)}
    assert ids == {"r" * 64}


@pytest.mark.parametrize("rid", ["", "   ", "\n"])
def test_blank_recall_writes_nothing(tmp_path, rid) -> None:
    assert not nudgehound.approval_answered(rid, env={nudgehound.ENV: str(tmp_path)})
    assert list(tmp_path.iterdir()) == []


def test_file_names_sort_in_write_order(tmp_path, monkeypatch) -> None:
    """NudgeHound reads the drop folder in name order: a recall must sort after its nudge."""
    env = {nudgehound.ENV: str(tmp_path)}
    clock = iter([1_797_000_000_999, 1_797_000_001_000])
    monkeypatch.setattr(nudgehound, "_now_ms", lambda: next(clock))
    nudgehound.approval_waiting("Bash", "req-1", env=env)
    nudgehound.approval_answered("req-1", env=env)
    names = sorted(p.name for p in tmp_path.iterdir())
    assert [json.loads((tmp_path / n).read_text()).get("recall") for n in names] == [None, "req-1"]
    assert all(re.fullmatch(r"phlegyas-\d{15}-[0-9a-f]{32}\.json", n) for n in names)


def test_recall_off_unless_the_folder_is_set(tmp_path) -> None:
    assert not nudgehound.approval_answered("req", env={})


def test_guard_side_recall_only_writes_to_the_default_folder(tmp_path, monkeypatch) -> None:
    class Entry:
        pw_dir = str(tmp_path / "home")

    monkeypatch.setattr(nudgehound.pwd, "getpwuid", lambda uid: Entry())
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    env = {nudgehound.ENV: str(elsewhere)}
    assert not nudgehound.approval_answered("req", env=env, default_folder_only=True)
    assert list(elsewhere.iterdir()) == []


# --- call sites ------------------------------------------------------------------------


@pytest.fixture
def recalls(monkeypatch):
    calls = []
    monkeypatch.setattr(
        nudgehound, "approval_answered", lambda *a, **k: calls.append((a, k)) or True
    )
    return calls


@pytest.fixture(autouse=True)
def _clear_stores():
    pending_approvals.clear()
    resolved_approvals.clear()
    yield
    pending_approvals.clear()
    resolved_approvals.clear()


def _pending(rid: str, expires_at: datetime | None = None) -> PendingApproval:
    p = PendingApproval(
        request_id=rid,
        tool_name="Bash",
        input_data={"command": "npm install x"},
        reason="Needs review",
        confidence=0.65,
        tier="tier3_needs_human",
        workflow_id="wf-001",
        agent_id="worker-001",
    )
    p.expires_at = expires_at
    pending_approvals[rid] = p
    return p


@pytest.mark.asyncio
async def test_human_answer_recalls(recalls) -> None:
    _pending("h-1")
    await handle_submit_approval({"request_id": "h-1", "decision": "deny", "approver_id": "me"})
    assert recalls == [(("h-1",), {})]


@pytest.mark.asyncio
@pytest.mark.parametrize(("decision", "recalled"), [("approve", True), ("deny", True), ("escalate_to_human", False)])  # fmt: skip
async def test_supervisor_answer_recalls_unless_escalated(recalls, decision, recalled) -> None:
    _pending("s-1")
    await call_tool(
        "supervisor_approve",
        {
            "request_id": "s-1",
            "decision": decision,
            "supervisor_id": "supervisor-001",
            "workflow_id": "wf-001",
            "reasoning": "r",
        },
    )
    assert recalls == ([(("s-1",), {})] if recalled else [])


def test_expiry_recalls(recalls) -> None:
    _pending("e-1", expires_at=datetime.now(UTC) - timedelta(seconds=1))
    cleanup_expired_pending()
    assert recalls == [(("e-1",), {})]


def test_blocking_hook_recalls_when_it_returns(monkeypatch, recalls) -> None:
    from phlegyas import hook_blocking

    class Req:
        request_id = "b-1"

    monkeypatch.setattr(hook_blocking, "create_waiting_request", lambda *a, **k: Req())
    monkeypatch.setattr(
        hook_blocking,
        "DecisionVerifier",
        lambda **k: type("V", (), {"decided_by": None, "signed": False, "request": Req})(),
    )
    monkeypatch.setattr(hook_blocking, "_delegate", lambda *a, **k: 0)
    config = hook_blocking.BlockingConfig(require_signed_decisions="off")
    assert hook_blocking._run_blocking_delegation("Bash", {"command": "x"}, config) == 0
    assert recalls == [(("b-1",), {"default_folder_only": True})]


def test_blocking_hook_recall_failure_never_changes_the_answer(monkeypatch) -> None:
    from phlegyas import hook_blocking

    class Req:
        request_id = "b-2"

    def boom(*a, **k):
        raise RuntimeError("x")

    monkeypatch.setattr(nudgehound, "approval_answered", boom)
    monkeypatch.setattr(hook_blocking, "create_waiting_request", lambda *a, **k: Req())
    monkeypatch.setattr(
        hook_blocking,
        "DecisionVerifier",
        lambda **k: type("V", (), {"decided_by": None, "signed": False, "request": Req})(),
    )
    monkeypatch.setattr(hook_blocking, "_delegate", lambda *a, **k: 2)
    config = hook_blocking.BlockingConfig(require_signed_decisions="off")
    assert hook_blocking._run_blocking_delegation("Bash", {"command": "x"}, config) == 2
