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
import re
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Any, NamedTuple, TextIO

if TYPE_CHECKING:
    from phlegyas.policy import Policy, ResolvedPolicy

PROCEED = 0
BLOCK = 2

_SELF_TEST_DANGEROUS = ("Bash", {"command": "rm -rf /"})
# Safe in any cwd: install-runtime.sh runs it as `nobody` from `/`, outside any
# project, where git (repo config and hooks are code) is not Tier 2.
_SELF_TEST_SAFE = ("Bash", {"command": "pwd"})


# Claude Code tools that only steer the session. What they start on this machine runs as
# further tool calls, which are judged on their own. A tool not listed here (a new one,
# any MCP tool) counts as unclear. So does Skill: a skill can run shell commands while it
# loads, and the guard may not see those.
_SESSION_TOOLS = frozenset(
    {
        "Agent",
        "AskUserQuestion",
        "EnterPlanMode",
        "ExitPlanMode",
        "StructuredOutput",
        "SubagentHandback",
        "Task",
        "TaskCreate",
        "TaskGet",
        "TaskList",
        "TaskOutput",
        "TaskStop",
        "TaskUpdate",
        "TodoWrite",
    }
)


class Verdict(NamedTuple):
    """One decision, as returned by ``_judge`` and recorded in the decision log."""

    code: int
    tier: str
    reason: str | None = None
    ask: bool = False  # proceed to a permission prompt (stdout JSON, exit 0)


def _block(reason: str) -> int:
    sys.stderr.write(f"Blocked by phlegyas: {reason}\n")
    sys.stderr.flush()
    return BLOCK


def _deny(tier: str, reason: str) -> Verdict:
    return Verdict(_block(reason), tier, reason)


def _allow(tier: str, reason: str | None = None) -> Verdict:
    return Verdict(PROCEED, tier, reason)


def _ask(tier: str, reason: str) -> Verdict:
    """Make Claude Code prompt the user, even for an allow-listed call. Exit 0."""
    return Verdict(PROCEED, tier, reason, ask=True)


def _answered_by(decided_by: object) -> str:
    """Who to name in a blocking decision's tier: responder, supervisor or human.

    Only for signed answers and denials. An unsigned approval names nobody, because
    any process running as the user could have written it. Anything unrecognised, a
    timeout included, is ``human``.
    """
    if decided_by == "responder":
        return "responder"
    if isinstance(decided_by, str) and (
        decided_by == "supervisor" or decided_by.startswith("supervisor:")
    ):
        return "supervisor"
    return "human"


def _emit_ask(reason: str) -> None:
    decision = {
        "hookEventName": "PreToolUse",
        "permissionDecision": "ask",
        "permissionDecisionReason": reason,
    }
    sys.stdout.write(json.dumps({"hookSpecificOutput": decision}) + "\n")
    sys.stdout.flush()


def _add_notes(seen: dict, notes) -> None:
    if notes:
        seen["notes"] = [*(seen.get("notes") or ()), *notes]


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


def _payload_cwd(raw: str) -> str | None:
    """The session's cwd: the payload's ``cwd``, else this hook's own (it runs there)."""
    try:
        cwd = json.loads(raw).get("cwd")
    except (json.JSONDecodeError, AttributeError):
        cwd = None
    if isinstance(cwd, str) and os.path.isabs(cwd):
        return cwd
    try:
        return os.getcwd()
    except OSError:
        return None


# Permission modes in which Claude Code may not ask about an unclear call. In an interactive
# session that can bypass permissions, plan mode runs such calls unasked too, and the payload
# says only "plan", as in any other plan mode.
_SKIPPING_MODES = {
    "bypassPermissions": "this session skips approvals",
    "plan": "a session in plan mode may skip approvals",
}


def _skipping_mode(raw: str) -> str | None:
    """The session's permission mode, if Claude Code may not ask in it."""
    try:
        mode = json.loads(raw).get("permission_mode")
    except (json.JSONDecodeError, AttributeError):
        return None
    return mode if isinstance(mode, str) and mode in _SKIPPING_MODES else None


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
    env = os.environ if env is None else env
    seen: dict = {}
    try:
        raw = (stdin if stdin is not None else sys.stdin).read()
        seen["raw"] = raw
        verdict = _judge(raw, env, policy, seen)
    except BaseException as exc:  # noqa: BLE001 - anything else would exit non-blocking
        verdict = _deny("guard_error", f"guard error ({type(exc).__name__}: {exc}); failing closed")
    code = BLOCK if verdict.code != PROCEED else PROCEED
    if code == PROCEED and verdict.ask:
        try:
            _emit_ask(verdict.reason or "phlegyas asks for confirmation")
        except BaseException as exc:  # noqa: BLE001 - an ask that can't be sent blocks
            verdict = _deny("guard_error", f"could not ask ({type(exc).__name__}); failing closed")
            code = BLOCK
    _record(env, verdict, code, seen)
    return code


def _record(env: Mapping[str, str], verdict: Verdict, code: int, seen: dict) -> None:
    """Append the decision to the user's decision log. Never raises."""
    try:
        from phlegyas import audit_log

        context = dict(seen.get("ctx") or {})
        permission_mode = audit_log.session_id(seen.get("raw", ""), "permission_mode")
        if permission_mode:
            context["permission_mode"] = permission_mode
        audit_log.record_decision(
            env,
            hook="claude",
            decision="deny" if code != PROCEED else ("ask" if verdict.ask else "allow"),
            tier=verdict.tier,
            tool=seen.get("tool"),
            input_data=seen.get("input"),
            reason=verdict.reason,
            judged_as=seen.get("judged_as"),
            context=context,
            session=audit_log.session_id(seen.get("raw", ""), "session_id"),
            notes=seen.get("notes"),
        )
    except BaseException:  # noqa: BLE001 - logging must never change a decision
        pass


def _gated_action(
    raw: str,
    tool_name: str,
    input_data: Any,
    env: Mapping[str, str],
    resolved,
    seen: dict,
    judged: tuple[str, Any] | None = None,
) -> Verdict | None:
    """Ask (interactive) or deny (unattended) an uncovered gated action when enforcing.

    ``judged`` is the call after tool aliases, when that differs: an MCP shell runs merges too.
    """
    from phlegyas.policy import GATED_LEVELS, gated_mode, gated_modes

    modes = gated_modes(resolved)
    if all(m == "off" for m in modes):
        return None
    mode = max(modes, key=GATED_LEVELS.index)  # until the action's class is known
    try:
        from dataclasses import replace

        from phlegyas import gated_actions

        action = gated_actions.find(tool_name, input_data)
        if action is None and judged is not None:
            action = gated_actions.find(*judged)
            if action is not None:  # it may run elsewhere, so no rule covers it
                action = replace(action, plain=False)
    except Exception as exc:  # noqa: BLE001 - finding failed
        _add_notes(seen, [f"gated_action_unchecked: {type(exc).__name__}: {exc}"])
        shell_input = judged[1] if judged is not None else input_data
        command = shell_input.get("command") if isinstance(shell_input, dict) else None
        if (
            mode == "enforce"
            and isinstance(command, str)
            and re.search(r"pr\s+merge|/merge\b|repo\s+delete|DELETE|rulesets", command)
        ):
            if resolved.noninteractive:
                return _deny("gated_action_uncovered", "phlegyas: could not check this merge")
            return _ask("gated_action_uncovered", "phlegyas: could not check this merge")
        return None
    if action is None:
        return None
    mode = gated_mode(resolved, action.classes)
    if mode == "off":
        return None
    rule = None
    unattended = bool(resolved.noninteractive)
    try:
        from phlegyas import askgate

        role = askgate.resolve_role({"cwd": _payload_cwd(raw)}, env)
        unattended = unattended or role.kind == askgate.UNATTENDED
        known = env.get("GH_HOST", "github.com") == "github.com" and (
            action.github_repo or askgate.implicit_target(role, env)
        )
        if action.coverable and not known:
            _add_notes(seen, ["gated_action_target_unknown: gh may merge in another repository"])
        elif action.coverable:  # only a plain merge; the other classes never reach a rule
            rules = askgate.load_standing_rules()
            _add_notes(seen, rules.notes)
            # Rules see where the merge goes, also when the command names no repository.
            target = replace(action, github_repo=known)
            rule = rules.covers(role, gated_actions.KIND, target.as_action())
    except Exception as exc:  # noqa: BLE001 - no rules: uncovered
        _add_notes(seen, [f"gated_action_rules_unavailable: {type(exc).__name__}: {exc}"])
    would = "covered" if rule else ("deny" if unattended else "ask")
    seen.setdefault("ctx", {})["gated_action"] = {
        "kind": action.kind,
        "class": action.classes[0],
        "classes": list(action.classes),
        "plain": action.plain,
        "github_repo": action.github_repo,
        "covered_by": rule,
        "would": would,
        "mode": mode,
    }
    if mode != "enforce" or rule:
        return None
    reason = (
        f"phlegyas: {action.kind} needs a human. No standing rule covers it "
        "(only a plain `gh` call can be covered; see phlegyas-rules check)."
    )
    if unattended:
        return _deny("gated_action_uncovered", reason)
    return _ask("gated_action_uncovered", reason)


def _only_steers(tool_name: str, input_data: dict) -> bool:
    """A session tool, unless it starts an agent elsewhere, whose calls no guard here sees."""
    return tool_name in _SESSION_TOOLS and input_data.get("isolation") in (None, "worktree")


def _is_unattended(raw: str, env: Mapping[str, str], resolved) -> bool:
    """Whether nobody is there to answer. Every claim in ``env`` can only say yes."""
    if resolved.noninteractive:
        return True
    from phlegyas import askgate

    return askgate.resolve_role({"cwd": _payload_cwd(raw)}, env).kind == askgate.UNATTENDED


def _approvals_skipped(
    raw: str, tool_name: str, input_data: dict, env: Mapping[str, str], resolved, seen: dict
) -> Verdict | None:
    """Ask (interactive) or deny (unattended) an unclear call nobody else would ask about.

    Advisory mode leaves such a call to Claude Code's prompt, and a session that skips
    approvals has none. ``log`` only records what ``enforce`` would do.
    """
    mode = resolved.skipped_approvals
    session = _skipping_mode(raw)
    if mode == "off" or session is None or _only_steers(tool_name, input_data):
        return None
    try:
        would = "deny" if _is_unattended(raw, env, resolved) else "ask"
    except Exception as exc:  # noqa: BLE001 - can't tell, so leave it to whoever is there
        _add_notes(seen, [f"approvals_skipped_role_unknown: {type(exc).__name__}: {exc}"])
        would = "ask"
    seen.setdefault("ctx", {})["approvals_skipped"] = {
        "mode": mode,
        "would": would,
        "session": session,
    }
    if mode != "enforce":
        return None
    reason = (
        f"phlegyas: {_SKIPPING_MODES[session]}, and this call is not on the safe list, "
        "so a human has to decide."
    )
    if would == "deny":
        return _deny("approvals_skipped", reason)
    return _ask("approvals_skipped", reason)


def _judge(
    raw: str, env: Mapping[str, str], policy: Policy | None, seen: dict | None = None
) -> Verdict:
    """Decide one call. ``seen`` collects what the decision log records."""
    seen = {} if seen is None else seen
    call = _tool_call(raw)
    if call is None:
        return _allow("unparseable", "no tool identity in hook input")
    tool_name, input_data = call
    seen.update(tool=tool_name, input=input_data)

    resolved = _resolve(env, policy)
    ctx = _session_context(env)
    seen["ctx"] = {k: v for k, v in ctx.items() if k != "repo"}
    # Which mode applied, and the signal behind it, so a log reader can tell
    # unattended sessions (blocking candidates) from interactive ones.
    seen["ctx"].update(mode=resolved.approval_mode, noninteractive=resolved.noninteractive)
    if env.get("CLAUDE_CODE_ENTRYPOINT"):
        seen["ctx"]["entrypoint"] = env["CLAUDE_CODE_ENTRYPOINT"]

    # Tool aliases (root-owned policy only) let the tiers judge an MCP shell or
    # file tool's payload as Bash or Read. `clean` False: never auto-approve.
    from phlegyas.tool_alias import normalize

    judged_name, judged_input, clean = normalize(tool_name, input_data, resolved.tool_aliases)
    seen["judged_as"] = judged_name

    # Tier 1: must be evaluable. Only the protected policy may fail open.
    # It sees both the original call and the aliased one.
    try:
        from phlegyas.tier1_dangerous import DangerousPatternDetector

        detector = DangerousPatternDetector()
        cwd = _payload_cwd(raw)
        is_dangerous, reason = detector.is_dangerous(tool_name, input_data, cwd=cwd)
        if not is_dangerous and judged_name != tool_name:
            is_dangerous, reason = detector.is_dangerous(judged_name, judged_input, cwd=cwd)
    except Exception as exc:  # noqa: BLE001
        if resolved.fail_open:
            return _allow("tier1_unavailable_fail_open", f"{type(exc).__name__}: {exc}")
        return _deny(
            "tier1_unavailable",
            f"Tier 1 unavailable ({type(exc).__name__}: {exc}); failing closed",
        )

    if is_dangerous:
        _notify_slack_sync(tool_name, input_data, f"BLOCKED (Tier 1): {reason}", "critical", ctx)
        return _deny("tier1_dangerous", str(reason))

    # A deny-patterns.json that is present but broken (with no good previous
    # copy) must not let its rules lapse quietly: ask on every call until fixed.
    try:
        from phlegyas import tier1_deny

        deny_rules = tier1_deny.load_rules()
        _add_notes(seen, deny_rules.notes)
        tier1_deny.warn_once(deny_rules.notes)
    except Exception as exc:  # noqa: BLE001
        deny_rules = None
        _add_notes(seen, [f"deny_patterns_unchecked: {type(exc).__name__}: {exc}"])
    if deny_rules is not None and deny_rules.state == "invalid":
        return _ask(
            "deny_patterns_invalid",
            f"phlegyas: {tier1_deny.DENY_PATTERNS_PATH} is broken ({deny_rules.error}), so "
            "its private deny rules are off. Fix it: validate with `python -m "
            "phlegyas.tier1_deny --check FILE`, then install it with sudo.",
        )

    # Ask-gate gated actions (merges): checked before any tier can approve, in
    # advisory mode too. `log` only records what `enforce` would do.
    judged = (judged_name, judged_input) if judged_name != tool_name else None
    gated = _gated_action(raw, tool_name, input_data, env, resolved, seen, judged)
    if gated is not None:
        return gated

    # Tier 2: an allowlist optimisation; a failure here just means Tier 3.
    try:
        from phlegyas.tier2_safe import SafeOperationDetector, SafePatternStore

        is_safe, category = False, None
        if clean:
            store = SafePatternStore()
            _add_notes(seen, store.notes)
            is_safe, category = SafeOperationDetector(user_store=store).is_safe(
                judged_name, judged_input
            )
    except Exception:  # noqa: BLE001
        is_safe = False

    if is_safe:
        return _allow("tier2_safe", category)

    # Tier 2.5: scripts a human pinned by hash in the root-owned trust store.
    # Also an allowlist: any failure here just means Tier 3.
    try:
        from phlegyas import tier2_5_trust

        is_trusted, why = False, None
        if clean:
            is_trusted, why = tier2_5_trust.load_trust_store().is_trusted(judged_name, judged_input)
    except Exception:  # noqa: BLE001
        is_trusted = False

    if is_trusted:
        return _allow("tier2_5_trusted_script", why)

    # Tier 3: ambiguous.
    if resolved.blocking:
        # Import failure propagates to main() and blocks.
        from phlegyas import hook_blocking

        config = hook_blocking.get_blocking_config(resolved, env)
        # The queue file holds the original call; a responder also needs these.
        config.context = {
            "cwd": _payload_cwd(raw),
            "judged_as": judged_name,
            "noninteractive": resolved.noninteractive,
        }
        if env.get("CLAUDE_CODE_ENTRYPOINT"):
            config.context["entrypoint"] = env["CLAUDE_CODE_ENTRYPOINT"]
        approved = hook_blocking.run_blocking_delegation(tool_name, input_data, config) == 0
        who = _answered_by(config.decided_by)
        if not config.signed and config.decided_by:
            seen["ctx"]["claimed_by"] = config.decided_by
        if not approved:
            return _deny(f"tier3_{who}_denied", "approval denied or timed out")
        if not config.signed:
            return _allow(
                "tier3_unsigned_approved", "approved in the queue file, without a signature"
            )
        return _allow(f"tier3_{who}_approved")

    # Advisory leaves this to Claude Code's own prompt, if the session still has one.
    skipped = _approvals_skipped(raw, tool_name, input_data, env, resolved, seen)
    if skipped is not None:
        return skipped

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
    return _allow("advisory_passthrough", "not in the safe list; advisory mode")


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

    try:  # report only: a broken rules file must not block installing a runtime
        from phlegyas import tier1_deny

        deny_rules = tier1_deny.load_rules()
        if deny_rules.state in ("invalid", "fallback"):
            sys.stderr.write(f"phlegyas guard self-test: WARNING: {deny_rules.notes[0]}\n")
    except Exception as exc:  # noqa: BLE001
        sys.stderr.write(f"phlegyas guard self-test: WARNING: deny-patterns unchecked: {exc}\n")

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
