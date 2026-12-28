"""Queue responder: answers blocked calls from unattended sessions before a human is asked.

In blocking mode the guard parks a Tier 3 call in the approval queue. When the
root-owned policy sets ``responder_timeout_seconds``, it first gives this process
that long to answer (``hook_blocking``, responder phase).

**It approves every request it may answer**, then records what the shadow judge
would have decided in ``judge.jsonl``. The verdict doesn't count yet: this stage
shows that answering works and collects verdicts on full, unclipped inputs.

It answers only a hook request from an unattended session that has no Cygnus
supervisor, was created after this process started, and is still inside the
responder window. After the window the human has been asked, so it stays out.
With the window off (the default) it answers nothing.

    python -I -m phlegyas.responder [--once] [--interval 1] [--max-usd-per-day 5]

The queue folder is user-writable. A forged request gets an approval nobody is
waiting for, and costs judge spend up to the daily cap.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import threading
import time
import uuid
from collections import deque
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from phlegyas import audit_log, file_queue, shadow_judge, signing
from phlegyas.hook_blocking import RESPONDER_HEARTBEAT_REL
from phlegyas.policy import ResolvedPolicy, current_policy
from phlegyas.sanitize import sanitize_value
from phlegyas.verifier import MAX_STATUS_BYTES, _Unreadable, read_small_file

STATE_REL = Path("Library/Application Support/phlegyas/responder-state.json")
JUDGE_INPUT_CHARS = 20_000  # per field; far above the decision log's clip


def _when(value: Any) -> float:
    """Epoch seconds of an ISO timestamp. Raises ValueError unless it has a zone."""
    if not isinstance(value, str):
        raise ValueError("not a timestamp")
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is None:
        raise ValueError("no time zone")
    return parsed.timestamp()


class Responder:
    """``scan`` answers requests; ``judge_waiting`` asks the judge about them afterwards.

    They are separate so that a slow judge never delays an answer or the heartbeat:
    ``main`` runs the judge in its own thread.
    """

    def __init__(
        self,
        *,
        home: Path,
        client: Any,
        queue_dir: Path | None = None,
        load_policy: Callable[[], ResolvedPolicy] = current_policy,
        owner_policy: str | None = None,
        model: str = shadow_judge.DEFAULT_MODEL,
        max_usd_per_day: float = 5.0,
        started: float | None = None,
    ):
        self.home = home
        self.client = client
        self.queue_dir = queue_dir
        self.load_policy = load_policy
        self.owner_policy = owner_policy
        self.model = model
        self.max_usd_per_day = max_usd_per_day
        # Whole seconds, like the created_at it is compared with.
        self.started = int(time.time() if started is None else started)
        self.waiting: deque[dict[str, Any]] = deque()
        self._seen: set[str] = set()
        self._state = shadow_judge._load_state(home / STATE_REL)

    # -- answering --------------------------------------------------------------

    def scan(self) -> int:
        """Answer every request that is ours; return how many. Writes the heartbeat."""
        policy = self.load_policy()
        answered = 0
        # Under enforce the guard ignores unsigned answers.
        if policy.responder_timeout_seconds > 0 and policy.require_signed_decisions != "enforce":
            answered = self._scan(
                self.queue_dir or policy.queue_dir or file_queue.DEFAULT_QUEUE_DIR,
                policy.responder_timeout_seconds,
            )
        heartbeat = self.home / RESPONDER_HEARTBEAT_REL
        heartbeat.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        tmp = heartbeat.with_suffix(".tmp")
        tmp.write_text(str(int(time.time())))
        os.replace(tmp, heartbeat)  # the guard never reads a half-written one
        return answered

    def _scan(self, queue_dir: Path, window: int) -> int:
        try:
            names = {n for n in os.listdir(queue_dir) if n.endswith(".json")}
        except OSError:
            return 0
        self._seen &= names
        answered = 0
        for name in sorted(names - self._seen):
            path = queue_dir / name
            try:
                raw = read_small_file(path, MAX_STATUS_BYTES)
            except _Unreadable:
                continue
            # Whether a request is ours never changes, so look at each one once.
            self._seen.add(name)
            request = self._ours(path.stem, raw, window)
            if request is None:
                continue
            try:
                self._approve(path, request)
            except OSError as exc:
                print(f"responder: cannot answer {name}: {exc}", file=sys.stderr)
                continue
            self.waiting.append(request)
            answered += 1
        return answered

    def _ours(self, stem: str, raw: bytes, window: int) -> dict[str, Any] | None:
        """The parsed request if we may answer it, else None."""
        try:
            data = json.loads(raw)
            if str(uuid.UUID(stem)) != stem or data["request_id"] != stem:
                return None
            created, expires = _when(data["created_at"]), _when(data["expires_at"])
            context, operation = data["context"], data["operation"]
            ok = (
                data["status"] == "pending"
                and data["source"] == "hook"
                and data.get("supervisor_id") is None
                and context["noninteractive"] is True
                and isinstance(operation["tool_name"], str)
                and signing.op_hash(operation) == data["op_hash"]
                and created >= self.started
                and time.time() < min(created + window, expires)
            )
        except Exception:  # noqa: BLE001 - malformed: leave it for the human
            return None
        return data if ok else None

    @staticmethod
    def _approve(path: Path, request: dict[str, Any]) -> None:
        data = {
            **request,
            "status": "approved",
            "decided_by": "responder",
            "decided_at": datetime.now(UTC).isoformat(),
        }
        tmp = path.with_suffix(".responder.tmp")
        tmp.unlink(missing_ok=True)
        with open(tmp, "w", opener=lambda p, f: os.open(p, f | os.O_EXCL, 0o600)) as fh:
            json.dump(data, fh, indent=2)
        try:
            with file_queue.answering(path.parent):
                if json.loads(read_small_file(path, MAX_STATUS_BYTES)).get("status") != "pending":
                    raise OSError("someone else answered it")
                os.replace(tmp, path)
        except (_Unreadable, ValueError, AttributeError) as exc:
            raise OSError("the request changed") from exc
        finally:
            tmp.unlink(missing_ok=True)

    # -- judging ----------------------------------------------------------------

    def judge_waiting(self) -> int:
        """Record the judge's verdict on each answered request; return how many."""
        count = 0
        while self.waiting:
            self._judge(self.waiting.popleft())
            count += 1
        return count

    def _judge(self, request: dict[str, Any]) -> None:
        operation, context = request["operation"], request["context"]
        line = {
            "ts": request["created_at"],
            "tool": operation["tool_name"],
            "judged_as": context.get("judged_as"),
            # The queue holds the raw call: mask it before it goes anywhere.
            "input": audit_log._clip(sanitize_value(operation["input"]), JUDGE_INPUT_CHARS),
            "cwd": context.get("cwd"),
            "agent": request.get("agent_id"),
            "entrypoint": context.get("entrypoint"),
        }
        record = shadow_judge.judge(
            line,
            self._state,
            client=self.client,
            owner_policy=self.owner_policy or shadow_judge.load_owner_policy(),
            model=self.model,
            max_usd_per_day=self.max_usd_per_day,
        )
        record.update(
            source="responder",
            request_id=request["request_id"],
            op_hash=request["op_hash"],
            answered="approved",
            input=audit_log._clip(line["input"]),
        )
        audit_log._append(
            self.home / shadow_judge.LOG_DIR_REL / "judge.jsonl", audit_log._encode(record)
        )
        shadow_judge._save_state(self.home / STATE_REL, self._state)


def _judge_forever(responder: Responder) -> None:
    while True:
        try:
            responder.judge_waiting()
        except Exception as exc:  # noqa: BLE001 - keep judging later requests
            print(f"responder: judging failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        time.sleep(1)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m phlegyas.responder")
    parser.add_argument("--once", action="store_true", help="one pass, then exit")
    parser.add_argument("--interval", type=float, default=1.0, help="seconds between passes")
    parser.add_argument("--max-usd-per-day", type=float, default=5.0)
    parser.add_argument("--model", default=shadow_judge.DEFAULT_MODEL)
    args = parser.parse_args(argv)
    if not os.environ.get("ANTHROPIC_API_KEY"):
        print("responder: ANTHROPIC_API_KEY is not set (run it under fnox exec)", file=sys.stderr)
        return 2
    from anthropic import Anthropic

    responder = Responder(
        home=Path.home(),
        client=Anthropic(timeout=60),
        model=args.model,
        max_usd_per_day=args.max_usd_per_day,
    )
    if args.once:
        responder.scan()
        responder.judge_waiting()
        return 0
    threading.Thread(target=_judge_forever, args=(responder,), daemon=True).start()
    while True:
        try:
            responder.scan()
        except Exception as exc:  # noqa: BLE001 - no heartbeat, so the guard asks the human
            print(f"responder: pass failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        time.sleep(args.interval)


if __name__ == "__main__":
    sys.exit(main())
