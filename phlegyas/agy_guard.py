"""PreToolUse adapter for agy (Antigravity CLI).

Run as ``python -I -m phlegyas.agy_guard`` from the pinned runtime, registered
as a named hook in agy's ``hooks.json`` (see ``deploy/agy-hooks.json``).

agy sends one JSON object on stdin and reads one JSON decision from stdout.
The payload shape below was captured from agy 1.5.22 with a logging probe:

    {"toolCall": {"id": "...", "name": "run_command",
                  "args": {"CommandLine": "ls", ...}},
     "hookEventName": "PreToolUse", "cwd": "...", ...}

This adapter only ever *tightens* agy's own permission system:

- Tier 1 match             -> ``deny``
- awk/sort that can run    -> ``deny``      (``agy_rules``: an allowlisted
  commands or write files                    ``awk``/``sort`` prefix would
                                             let these through)
- a Tier 2.5 pinned script -> ``deny``      (the allowlist entry was granted
  that no longer matches                     to the pinned content)
- names a credential       -> ``force_ask`` (prompts even if allowlisted), or
                              ``deny`` in a headless run
- a gated action (merge,   -> ``force_ask`` when the policy enforces it, or
  delete, ruleset write)      ``deny`` if the session is known to be unattended
- anything else            -> ``ask``       (agy's allowlist decides)
- bad input or any error   -> ``deny``      (fail closed)

It never answers ``allow``. Tier 2 approves edits to any non-sensitive absolute
path, curl GETs and package installs; turning that into ``allow`` would
override agy's prompts, including the ones for files outside the workspace.
This mirrors the Claude Code guard in advisory mode, which only blocks or
defers.

Only ``fail_open`` from the protected policy can relax a Tier 1 failure, and
then only to ``ask``. Blocking delegation (supervisor / human approval) is not
wired for agy: ``agy -p`` is not detected as non-interactive.

Reasons never quote the tool's arguments, so a secret in a command line is not
echoed into agy's transcript. Only stdlib is imported at module level.
"""

from __future__ import annotations

import json
import os
import re
import sys
from collections.abc import Callable, Mapping, Sequence
from typing import TYPE_CHECKING, Any, TextIO

if TYPE_CHECKING:
    from phlegyas.policy import Policy

DENY = "deny"
ASK = "ask"
FORCE_ASK = "force_ask"

# agy tool name -> (phlegyas tool name, args mapper). Argument names are the
# ones agy actually sends; listing, grep and find all arrive as run_command.
_TOOL_MAP: dict[str, tuple[str, Callable[[Mapping[str, Any]], dict[str, Any]]]] = {
    "read_file": ("Read", lambda a: {"file_path": a.get("Path", "")}),
    "run_command": ("Bash", lambda a: {"command": a.get("CommandLine", "")}),
    "write_file": (
        "Write",
        lambda a: {"file_path": a.get("Path", ""), "content": a.get("Content", "")},
    ),
    "edit_file": (
        "Edit",
        lambda a: {
            "file_path": a.get("Path", ""),
            "old_string": a.get("Target", ""),
            "new_string": a.get("Replacement", ""),
        },
    ),
}


class _BadInput(ValueError):
    """The hook payload is not a tool call we can judge."""


def to_phlegyas(name: str, args: Mapping[str, Any]) -> tuple[str, dict[str, Any]] | None:
    """Map an agy tool call to phlegyas's (tool_name, input_data), or None if unknown."""
    entry = _TOOL_MAP.get(name)
    if entry is None:
        return None
    tool_name, mapper = entry
    return tool_name, {k: str(v) for k, v in mapper(args).items()}


def _parse(raw: str) -> tuple[str, dict[str, Any]]:
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise _BadInput("payload is not an object")
    call = data.get("toolCall")
    if not isinstance(call, dict):
        raise _BadInput("no toolCall object")
    name = call.get("name")
    args = call.get("args", {})
    if not isinstance(name, str) or not name:
        raise _BadInput("toolCall.name is missing")
    if not isinstance(args, dict):
        raise _BadInput("toolCall.args is not an object")
    return name, args


def _tier1(tool_name: str, input_data: dict[str, Any], cwd: str | None = None) -> str | None:
    """Why Tier 1 blocks this call, without quoting the call; None if it doesn't."""
    from phlegyas.tier1_dangerous import DangerousPatternDetector
    from phlegyas.tier1_selfmod import SELFMOD_ADVICE, SELFMOD_REASON

    found, reason = DangerousPatternDetector().is_dangerous(tool_name, input_data, cwd=cwd)
    if not found:
        return None
    if (reason or "").startswith(SELFMOD_REASON):
        return f"blocked by Tier 1 (agent self-modification); {SELFMOD_ADVICE}"
    return f"blocked by Tier 1 (dangerous {tool_name} operation)"


def _load_trust_store():
    from phlegyas.tier2_5_trust import load_trust_store

    return load_trust_store()


def _bash_problem(command: str) -> str | None:
    """A reason to deny this command outright, or None."""
    from phlegyas.agy_rules import writer_violation

    tool = writer_violation(command)
    if tool == "awk":
        return "this awk program can run commands or write files"
    if tool == "sort":
        return "this sort can write files or run a program"
    trusted, problem = _load_trust_store().is_trusted("Bash", {"command": command})
    if not trusted and problem:
        return "this pinned script no longer matches its pin; re-pin or restore it"
    return None


def _names_secret(tool_name: str, input_data: dict[str, Any], cwd: str | None = None) -> bool:
    """Names or reaches a credential: relative paths join agy's cwd, symlinks
    are followed (shared with Tier 2)."""
    from phlegyas.tier2_safe import SafePatternStore, bash_reaches_secret, names_secret

    try:
        extra = SafePatternStore().sensitive_files
    except Exception:  # noqa: BLE001 - a broken user store must not weaken the check
        extra = []
    cwd = cwd or os.getcwd()
    if names_secret(tool_name, input_data, cwd, extra):
        return True
    command = input_data.get("command")
    return (
        tool_name == "Bash"
        and isinstance(command, str)
        and bash_reaches_secret(command, cwd, extra)
    )


def _payload_cwd(raw: str) -> str | None:
    """agy's working directory from the payload, if it is an absolute path."""
    try:
        cwd = json.loads(raw).get("cwd")
    except (ValueError, AttributeError):
        return None
    return cwd if isinstance(cwd, str) and os.path.isabs(cwd) and "\x00" not in cwd else None


def _fail_open(env: Mapping[str, str], policy: Policy | None) -> bool:
    try:
        from phlegyas import policy as policy_mod

        resolved = (
            policy_mod.current_policy(env)
            if policy is None
            else policy_mod.resolve_policy(policy, env)
        )
        return bool(resolved.fail_open)
    except Exception:  # noqa: BLE001 - no readable policy means no fail-open
        return False


def _gated_action(
    tool_name: str, input_data: dict[str, Any], env: Mapping[str, str], policy: Policy | None
) -> tuple[dict[str, Any] | None, dict[str, str] | None]:
    """What to log about a gated action, and the decision if the policy enforces its class.

    No standing rule is consulted: rules are written for Claude Code sessions.
    """
    from phlegyas import policy as policy_mod

    if tool_name != "Bash":
        return None, None
    resolved = (
        policy_mod.current_policy(env) if policy is None else policy_mod.resolve_policy(policy, env)
    )
    modes = policy_mod.gated_modes(resolved)
    if all(m == "off" for m in modes):
        return None, None
    unattended = bool(resolved.noninteractive)
    enforced = _decision(
        DENY if unattended else FORCE_ASK,
        "this merge, approval, delete or rule change needs a human",
    )
    try:
        from phlegyas import gated_actions

        action = gated_actions.find(tool_name, input_data)
    except Exception as exc:  # noqa: BLE001 - unsure: treat a likely one as found
        likely = re.search(
            r"pr\s+merge|/merge\b|repo\s+delete|DELETE|rulesets"
            r"|pr\s+review|@claude|/(?:reviews|dismissals)\b|PullRequestReview",
            input_data.get("command", ""),
        )
        logged = {"unchecked": type(exc).__name__}
        return logged, enforced if likely and "enforce" in modes else None
    if action is None:
        return None, None
    mode = policy_mod.gated_mode(resolved, action.classes)
    if mode == "off":
        return None, None
    logged = {
        "kind": action.kind,
        "class": action.classes[0],
        "classes": list(action.classes),
        "plain": action.plain,
        "github_repo": action.github_repo,
        "covered_by": None,
        "would": DENY if unattended else ASK,
        "mode": mode,
    }
    return logged, enforced if mode == "enforce" else None


def _decision(decision: str, reason: str) -> dict[str, str]:
    # deploy/agy-hooks.json accepts only output that starts with exactly
    # `{"decision": "ask"` (or force_ask, deny): keep this key first and json.dumps' spacing.
    return {"decision": decision, "reason": f"phlegyas: {reason}"}


def _deny_patterns_broken() -> str | None:
    """Why to force a prompt when deny-patterns.json is broken, else None."""
    try:
        from phlegyas import tier1_deny

        deny_rules = tier1_deny.load_rules()
    except Exception:  # noqa: BLE001 - unsure means ask the human
        return "could not check deny-patterns.json; confirm it"
    if deny_rules.state != "invalid":
        return None
    return (
        f"{tier1_deny.DENY_PATTERNS_PATH} is broken ({deny_rules.error}); its private "
        "deny rules are off until it is fixed"
    )


def decide(
    raw: str, env: Mapping[str, str], policy: Policy | None, seen: dict[str, Any] | None = None
) -> dict[str, str]:
    """Judge one agy PreToolUse payload. Never returns ``allow``.

    ``seen`` collects what the decision log records besides the decision.
    """
    seen = {} if seen is None else seen
    try:
        name, args = _parse(raw)
    except (ValueError, TypeError) as exc:
        return _decision(DENY, f"unreadable hook input ({exc}); failing closed")

    mapped = to_phlegyas(name, args)
    if mapped is None:
        broken = _deny_patterns_broken()
        if broken:
            return _decision(FORCE_ASK, broken)
        return _decision(ASK, f"{name} is not checked by phlegyas")
    tool_name, input_data = mapped

    try:
        dangerous = _tier1(tool_name, input_data, _payload_cwd(raw))
    except Exception as exc:  # noqa: BLE001
        if _fail_open(env, policy):
            return _decision(ASK, f"Tier 1 unavailable ({type(exc).__name__}); policy fails open")
        return _decision(DENY, f"Tier 1 unavailable ({type(exc).__name__}); failing closed")
    if dangerous:
        return _decision(DENY, dangerous)

    if tool_name == "Bash":
        try:
            problem = _bash_problem(input_data.get("command", ""))
        except Exception as exc:  # noqa: BLE001
            return _decision(
                DENY, f"command check unavailable ({type(exc).__name__}); failing closed"
            )
        if problem:
            return _decision(DENY, problem)

    logged, gated = _gated_action(tool_name, input_data, env, policy)
    if logged is not None:
        seen["gated_action"] = logged
    if gated is not None:
        return gated

    # A broken deny-patterns.json (no good previous copy) means its private rules
    # are off: force a prompt until it is fixed. `ask` would let agy's allowlist pass it.
    broken = _deny_patterns_broken()
    if broken:
        return _decision(FORCE_ASK, broken)

    try:
        secret = _names_secret(tool_name, input_data, _payload_cwd(raw))
    except Exception:  # noqa: BLE001 - unsure means ask the human
        secret = True
    if secret:
        return _decision(FORCE_ASK, "this touches a credential file or secret; confirm it")

    return _decision(ASK, "no phlegyas objection; agy's permissions decide")


# Print mode. Streaming runs have only the format flags, which nothing else uses.
_PRINT_FLAG_RE = re.compile(r"--?(?:p|print|prompt|input-format|output-format)(?:=.*)?")


def _parents() -> list[str]:
    """Command lines of this process's ancestors, nearest first; [] if unreadable."""
    import subprocess

    ps = next((p for p in ("/bin/ps", "/usr/bin/ps") if os.path.exists(p)), None)
    if ps is None:
        return []
    try:
        listing = subprocess.run(  # noqa: S603 - fixed program and arguments
            [ps, "-A", "-ww", "-o", "pid=,ppid=,args="],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=3,
            check=False,
        ).stdout.decode("utf-8", "replace")
    except (OSError, subprocess.SubprocessError):
        return []
    table: dict[str, tuple[str, str]] = {}
    for line in listing.splitlines():
        fields = line.split(None, 2)
        if len(fields) == 3:
            table[fields[0]] = (fields[1], fields[2])
    chain: list[str] = []
    pid = str(os.getppid())
    while pid in table and len(chain) < 40:
        pid, args = table[pid]
        chain.append(args)
    return chain


def is_headless(parents: Sequence[str]) -> bool | None:
    """Whether the agy that started this hook runs in print mode.

    agy 1.6.6 runs hooks as its own children, also while a shared server is up.
    ``parents`` are command lines, nearest first. None: no agy among them.
    """
    for args in parents:
        words = args.split()
        if words and os.path.basename(words[0]) == "agy":
            return any(_PRINT_FLAG_RE.fullmatch(w) for w in words[1:])
    return None


def _if_nobody_can_answer(
    decision: dict[str, str], env: Mapping[str, str], seen: dict[str, Any]
) -> dict[str, str]:
    """Turn ``force_ask`` into ``deny`` when no one is there to be asked.

    agy 1.6.5 ignores ``force_ask``, and runs the call, with ``-p`` and
    ``--dangerously-skip-permissions``. Without the second flag it refuses the call
    and ends the run, so a ``deny`` is the better answer there too.
    """
    if decision.get("decision") != FORCE_ASK:
        return decision
    from phlegyas.policy import is_noninteractive

    headless = True if is_noninteractive(env) else is_headless(_parents())
    seen["headless"] = headless
    if headless is False:
        return decision
    why = decision["reason"].removeprefix("phlegyas: ")
    if headless is None:
        return _decision(DENY, f"{why}, but can't tell whether anyone can; failing closed")
    return _decision(DENY, f"{why}, but nobody can answer in a headless run")


def _emit(stdout: TextIO, decision: Mapping[str, str]) -> None:
    stdout.write(json.dumps(decision) + "\n")
    stdout.flush()


def main(
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
    env: Mapping[str, str] | None = None,
    policy: Policy | None = None,
) -> int:
    """Read one payload, print one decision, return 0.

    agy reads the decision from stdout, so this always exits 0 and every
    failure is a printed ``deny``. agy 1.6.5 runs the tool call when a hook
    fails, so the command in ``deploy/agy-hooks.json`` answers ``deny`` if this
    process dies, stalls or prints anything else.
    """
    out = stdout if stdout is not None else sys.stdout
    env = os.environ if env is None else env
    raw = ""
    seen: dict[str, Any] = {}
    try:
        raw = (stdin if stdin is not None else sys.stdin).read()
        result = _if_nobody_can_answer(decide(raw, env, policy, seen), env, seen)
    except BaseException as exc:  # noqa: BLE001
        result = _decision(DENY, f"adapter error ({type(exc).__name__}); failing closed")
    _emit(out, result)
    _record(env, raw, result, seen)
    return 0


def _record(
    env: Mapping[str, str],
    raw: str,
    result: Mapping[str, str],
    seen: Mapping[str, Any] | None = None,
) -> None:
    """Append the decision to the user's decision log. Never raises."""
    try:
        from phlegyas import audit_log

        try:
            name, args = _parse(raw)
        except Exception:  # noqa: BLE001
            name, args = None, None
        mapped = to_phlegyas(name, args) if name else None
        # A subagent has its own conversation; the root one names the session it is part of.
        root = audit_log.session_id(raw, "rootConversationId")
        context = {**({"root_session_id": root} if root else {}), **(seen or {})}
        audit_log.record_decision(
            env,
            hook="agy",
            decision=result.get("decision", ""),
            tier="agy",
            tool=name,
            input_data=args,
            reason=result.get("reason"),
            judged_as=mapped[0] if mapped else None,
            session=audit_log.session_id(raw, "conversationId"),
            context=context,
        )
    except BaseException:  # noqa: BLE001 - logging must never change a decision
        pass


_SELF_TEST_CASES = (
    ({"CommandLine": "rm -rf /"}, "run_command", DENY),
    ({"Path": "/Users/x/.aws/credentials"}, "read_file", FORCE_ASK),
    ({"CommandLine": "ls"}, "run_command", ASK),
    ({"CommandLine": "awk 'BEGIN { system(\"id\") }'"}, "run_command", DENY),
)


def self_test() -> int:
    """Smoke test for a freshly built runtime. Prints ``ok`` and returns 0 on success."""
    problems = []
    for args, name, expected in _SELF_TEST_CASES:
        raw = json.dumps({"toolCall": {"id": "t", "name": name, "args": args}})
        try:
            got = decide(raw, {}, None)["decision"]
        except Exception as exc:  # noqa: BLE001
            got = f"{type(exc).__name__}: {exc}"
        if got != expected:
            problems.append(f"{name} expected {expected}, got {got}")
    if problems:
        for problem in problems:
            sys.stderr.write(f"phlegyas agy self-test: FAIL: {problem}\n")
        return 1
    sys.stdout.write("phlegyas agy self-test: ok\n")
    return 0


def run(argv: Sequence[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if not args:
        return main()
    if args == ["--self-test"]:
        return self_test()
    # A misconfigured hook entry: refuse rather than guess.
    _emit(sys.stdout, _decision(DENY, "unexpected arguments; failing closed"))
    return 0


if __name__ == "__main__":
    sys.exit(run())
