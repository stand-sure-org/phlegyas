"""PreToolUse guard: the hook entry point (DESIGN §4.2).

Run as ``python -I -m phlegyas.guard`` from the pinned runtime. ``-I`` ignores
``PYTHONPATH``, the user site and the cwd, so a project can't shadow the package.

Exit codes are the contract with Claude Code: 0 lets the tool run, 2 blocks it
(stderr is shown). Any other code is a *non-blocking* error, so every failure
path here maps to 2.

Behaviour matches the old ``~/.claude/hooks/phlegyas-guardrail-v2.py`` except:

- ``fail_open`` comes only from the protected policy (DESIGN §3.2 rule 3);
  ``PHLEGYAS_GUARD_FAIL_OPEN`` is ignored. It covers Tier 1 being unavailable,
  nothing else.
- Blocking mode is decided by the resolved policy, and a failure to load the
  blocking machinery blocks (the old hook fell back to advisory).
- The advisory notification carries the S1 risk label, not a hardcoded one.
- Tier 2.5 (the root-owned script trust store) is checked after Tier 2; the
  old hook never consulted it.

Only stdlib is imported at module level. Tier 1 runs on every tool call, so the
signing stack and the SDKs load only on the paths that need them.
"""

from __future__ import annotations

import json
import os
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import TYPE_CHECKING, TextIO

if TYPE_CHECKING:
    from phlegyas.policy import Policy, ResolvedPolicy

PROCEED = 0
BLOCK = 2

_SELF_TEST_DANGEROUS = ("Bash", {"command": "rm -rf /"})
_SELF_TEST_SAFE = ("Bash", {"command": "git status"})


def _block(reason: str) -> int:
    sys.stderr.write(f"Blocked by phlegyas: {reason}\n")
    sys.stderr.flush()
    return BLOCK


def _tool_call(raw: str) -> tuple[str, dict] | None:
    """Parse hook stdin. None means there is no tool identity to judge."""
    try:
        data = json.loads(raw) if raw.strip() else {}
    except json.JSONDecodeError:
        return None
    if not isinstance(data, dict):
        return None
    tool_name = data.get("tool_name", "")
    if not tool_name or not isinstance(tool_name, str):
        return None
    # Claude Code sends `tool_input`; accept legacy `input` too.
    input_data = data.get("tool_input")
    if input_data is None:
        input_data = data.get("input", {})
    if not isinstance(input_data, dict):
        input_data = {}
    return tool_name, input_data


def _session_context(env: Mapping[str, str]) -> dict[str, str]:
    ctx = {"repo": Path(os.getcwd()).name}
    for key, var in (
        ("agent", "CYGNUS_AGENT_ID"),
        ("task", "CYGNUS_TASK_ID"),
        ("vt", "VT_SESSION_ID"),
    ):
        value = env.get(var)
        if value:
            ctx[key] = value
    return ctx


def _resolve(env: Mapping[str, str], policy: Policy | None) -> ResolvedPolicy:
    from phlegyas import policy as policy_mod

    if policy is None:
        return policy_mod.current_policy(env)
    return policy_mod.resolve_policy(policy, env)


def main(
    stdin: TextIO | None = None,
    env: Mapping[str, str] | None = None,
    policy: Policy | None = None,
) -> int:
    """Judge one tool call. Returns 0 (proceed) or 2 (block), never anything else.

    ``policy`` is injectable for tests only as an argument; nothing reads a
    policy path or fail-open switch from the environment.
    """
    try:
        raw = (stdin if stdin is not None else sys.stdin).read()
        env = os.environ if env is None else env
        return _judge(raw, env, policy)
    except BaseException as exc:  # noqa: BLE001 - anything else would exit non-blocking
        return _block(f"guard error ({type(exc).__name__}: {exc}); failing closed")


def _judge(raw: str, env: Mapping[str, str], policy: Policy | None) -> int:
    call = _tool_call(raw)
    if call is None:
        return PROCEED
    tool_name, input_data = call

    resolved = _resolve(env, policy)
    ctx = _session_context(env)

    # Tool aliases (root-owned policy only) let the tiers judge an MCP shell or
    # file tool's payload as Bash or Read. `clean` False: never auto-approve.
    from phlegyas.tool_alias import normalize

    judged_name, judged_input, clean = normalize(tool_name, input_data, resolved.tool_aliases)

    # Tier 1: must be evaluable. Only the protected policy may fail open.
    # It sees both the original call and the aliased one.
    try:
        from phlegyas.tier1_dangerous import DangerousPatternDetector

        detector = DangerousPatternDetector()
        is_dangerous, reason = detector.is_dangerous(tool_name, input_data)
        if not is_dangerous and judged_name != tool_name:
            is_dangerous, reason = detector.is_dangerous(judged_name, judged_input)
    except Exception as exc:  # noqa: BLE001
        if resolved.fail_open:
            return PROCEED
        return _block(f"Tier 1 unavailable ({type(exc).__name__}: {exc}); failing closed")

    if is_dangerous:
        _notify_slack_sync(tool_name, input_data, f"BLOCKED (Tier 1): {reason}", "critical", ctx)
        return _block(str(reason))

    # Tier 2: an allowlist optimisation; a failure here just means Tier 3.
    try:
        from phlegyas.tier2_safe import SafeOperationDetector, SafePatternStore

        is_safe = False
        if clean:
            is_safe, _category = SafeOperationDetector(user_store=SafePatternStore()).is_safe(
                judged_name, judged_input
            )
    except Exception:  # noqa: BLE001
        is_safe = False

    if is_safe:
        return PROCEED

    # Tier 2.5: scripts a human pinned by hash in the root-owned trust store.
    # Also an allowlist: any failure here just means Tier 3.
    try:
        from phlegyas import tier2_5_trust

        is_trusted = False
        if clean:
            is_trusted, _why = tier2_5_trust.load_trust_store().is_trusted(
                judged_name, judged_input
            )
    except Exception:  # noqa: BLE001
        is_trusted = False

    if is_trusted:
        return PROCEED

    # Tier 3: ambiguous.
    if resolved.blocking:
        # Import failure propagates to main() and blocks.
        from phlegyas import hook_blocking

        config = hook_blocking.get_blocking_config(resolved, env)
        if hook_blocking.run_blocking_delegation(tool_name, input_data, config) != 0:
            return _block("approval denied or timed out")
        return PROCEED

    # Advisory: pass through, notify only for autonomous agents.
    if ctx.get("agent") and ctx["agent"] != "interactive":
        from phlegyas.risk import UNCLASSIFIED

        _notify_slack_sync(
            tool_name,
            input_data,
            f"Ambiguous operation (not in safe list): {tool_name}",
            UNCLASSIFIED,
            ctx,
        )
    return PROCEED


def _notify_slack_sync(
    tool_name: str,
    input_data: dict,
    reasoning: str,
    category: str,
    ctx: dict[str, str],
) -> None:
    """Best-effort Slack notification with session context. Never blocks, never raises."""
    try:
        from phlegyas.slack import SlackApprovalService

        if not SlackApprovalService.is_available():
            return

        import asyncio

        repo = ctx.get("repo", "unknown")
        agent = ctx.get("agent", "interactive")
        parts = [f"repo={repo}"] + [f"{k}={ctx[k]}" for k in ("agent", "task", "vt") if k in ctx]
        service = SlackApprovalService()
        asyncio.run(
            service.notify_pending(
                tool_name=tool_name,
                input_data=input_data,
                reasoning=f"[{' | '.join(parts)}] {reasoning}",
                category=category,
                request_id=f"hook-{repo}-{agent}-{tool_name}",
            )
        )
    except Exception:  # noqa: BLE001
        pass


def self_test() -> int:
    """Smoke test for a freshly built runtime. Prints ``ok`` and returns 0 on success."""
    problems: list[str] = []
    try:
        from phlegyas.tier1_dangerous import DangerousPatternDetector
        from phlegyas.tier2_safe import SafeOperationDetector

        detector = DangerousPatternDetector()
        if not detector.is_dangerous(*_SELF_TEST_DANGEROUS)[0]:
            problems.append("Tier 1 missed a known-dangerous sample")
        if detector.is_dangerous(*_SELF_TEST_SAFE)[0]:
            problems.append("Tier 1 flagged a known-safe sample")
        if not SafeOperationDetector().is_safe(*_SELF_TEST_SAFE)[0]:
            problems.append("Tier 2 missed a known-safe sample")
        # The blocking path imports these lazily; they must import in the runtime.
        from phlegyas import hook_blocking, signing  # noqa: F401
        from phlegyas.policy import DEFAULT_POLICY  # noqa: F401
    except Exception as exc:  # noqa: BLE001
        problems.append(f"{type(exc).__name__}: {exc}")

    if problems:
        for problem in problems:
            sys.stderr.write(f"phlegyas guard self-test: FAIL: {problem}\n")
        return 1
    sys.stdout.write("phlegyas guard self-test: ok\n")
    return 0


def run(argv: Sequence[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if not args:
        return main()
    if args == ["--self-test"]:
        return self_test()
    # An unexpected argument means a misconfigured hook entry: block.
    return _block(f"unexpected arguments {args!r}; failing closed")


if __name__ == "__main__":
    sys.exit(run())
