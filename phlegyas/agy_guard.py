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
- names a credential       -> ``force_ask`` (prompts even if allowlisted)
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


def _tier1(tool_name: str, input_data: dict[str, Any], cwd: str | None = None) -> bool:
    from phlegyas.tier1_dangerous import DangerousPatternDetector

    return DangerousPatternDetector().is_dangerous(tool_name, input_data, cwd=cwd)[0]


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


def _decision(decision: str, reason: str) -> dict[str, str]:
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


def decide(raw: str, env: Mapping[str, str], policy: Policy | None) -> dict[str, str]:
    """Judge one agy PreToolUse payload. Never returns ``allow``."""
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
        return _decision(DENY, f"blocked by Tier 1 (dangerous {tool_name} operation)")

    if tool_name == "Bash":
        try:
            problem = _bash_problem(input_data.get("command", ""))
        except Exception as exc:  # noqa: BLE001
            return _decision(
                DENY, f"command check unavailable ({type(exc).__name__}); failing closed"
            )
        if problem:
            return _decision(DENY, problem)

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
    failure is a printed ``deny``. (If it did exit non-zero, agy refuses the
    tool call anyway.)
    """
    out = stdout if stdout is not None else sys.stdout
    env = os.environ if env is None else env
    raw = ""
    try:
        raw = (stdin if stdin is not None else sys.stdin).read()
        result = decide(raw, env, policy)
    except BaseException as exc:  # noqa: BLE001
        result = _decision(DENY, f"adapter error ({type(exc).__name__}); failing closed")
    _emit(out, result)
    _record(env, raw, result)
    return 0


def _record(env: Mapping[str, str], raw: str, result: Mapping[str, str]) -> None:
    """Append the decision to the user's decision log. Never raises."""
    try:
        from phlegyas import audit_log

        try:
            name, args = _parse(raw)
        except Exception:  # noqa: BLE001
            name, args = None, None
        mapped = to_phlegyas(name, args) if name else None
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
