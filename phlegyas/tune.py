"""
phlegyas-tune report: what the guard's own log says enforcement would change.

    phlegyas-tune report                      # ~/Library/Logs/phlegyas/guard.jsonl
    phlegyas-tune report old.jsonl new.jsonl --days 7
    some-log-export | phlegyas-tune report -  # one guard line per line
    phlegyas-tune report --json
    phlegyas-tune report --examples 3         # also show calls, cut and escaped

Read-only: it writes no file, runs no command and uses no network. It prints counts and fixed
wording, because agents write the text in the log and an agent may read the report. It never
prints configuration: what to change is a person's decision, which ``phlegyas-tune draft``
(``tune_draft``) takes as flags, without the log. Design:
``.specify/features/phlegyas-tune/DESIGN.md``.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import re
import shlex
import sys
from collections import Counter
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from phlegyas import argv as shell_argv
from phlegyas import audit_log, gated_actions, tier2_5_trust, tier2_bash, tier2_safe, tune_draft
from phlegyas import policy as policy_mod
from phlegyas.cli_output import shown
from phlegyas.policy import GATE_CLASSES
from phlegyas.tier1_dangerous import DangerousPatternDetector
from phlegyas.tune_log import Log, Row, read

_EXAMPLE_CHARS = 200

# --- Tier 1 denials ----------------------------------------------------------------------

# The start of a Tier 1 reason -> what the report calls it. First match wins.
_KINDS = (
    (DangerousPatternDetector.RM_REASON, "recursive delete"),
    ("Blocked: Destructive operation", "other destructive command"),
    ("Blocked: Dangerous git operation", "dangerous git command"),
    ("Blocked: bypassing git hooks", "git hook bypass"),
    ("Blocked: Agent self-modification", "agent changing its own setup"),
    ("Blocked: Dangerous infrastructure", "infrastructure command"),
    ("Blocked: Production environment", "production environment"),
    ("Blocked: Potentially dangerous network", "network command"),
    ("Blocked: Command obfuscation", "obfuscated command"),
    ("Blocked: Attempting to", "credentials in a tracked file"),
    ("Blocked: private deny rule", "private deny rule"),
    ("Blocked: the command's variables", "too complex to check"),
)
_OTHER_KIND = "other rule"
GUESSES = ("only in quoted text", "scratch folder", "build output")

_HEREDOC = re.compile(r"<<-?[ \t]*(['\"]?)(\w+)\1([^\n]*)\n.*?^[ \t]*\2[ \t]*$", re.S | re.M)
_QUOTED = re.compile(r"'[^']*'|\"(?:[^\"\\]|\\.)*\"", re.S)
# Programs that may run text they are given, so quoting proves nothing.
_RUNS_TEXT = re.compile(
    r"\b(?:ba|z|da|k|fi)?sh\b|\b(?:eval|exec|source|ssh|xargs|find|parallel|watch|sudo|su|env"
    r"|python[\d.]*|node|deno|bun|perl|ruby|php|awk|osascript|docker|podman|kubectl|make|at"
    r"|crontab|tmux|screen|nohup|timeout|time|trap)\b"
)
_CALLS_GITHUB = re.compile(r"\b(?:gh|curl)\s")
_SCRATCH = ("/tmp", "/private/tmp", "/var/folders", "/private/var/folders")
_BUILD_OUTPUT = frozenset(
    {"node_modules", "dist", "build", "out", "target", "bin", "obj", ".venv", "venv", "coverage",
     "htmlcov", "__pycache__", ".pytest_cache", ".ruff_cache", ".mypy_cache", ".next", ".turbo"}
)  # fmt: skip
_ASSIGNED = re.compile(
    r"(?:^|[;&\n(]|\bexport[ \t])[ \t]*(\w+)=([\"']?)([\w./@%+:,-]*)\2(?=$|[\s;&)])"
)
_VARIABLE = re.compile(r"\$(?:\{(\w+)\}|(\w+))")  # not `${S%/*}` and the like
_EXPANDS = set("$`*?[{~")


def _kind(reason: str) -> str:
    return next((name for start, name in _KINDS if reason.startswith(start)), _OTHER_KIND)


def _blank(m: re.Match[str]) -> str:
    """A quoted string with words in it, blanked unless the shell runs part of it."""
    text = m.group(0)
    runs = text[0] == '"' and ("$(" in text or "`" in text)
    return text if runs or not re.search(r"\s", text) else "_"


def _without_quoted_text(command: str) -> str:
    def heredoc(m: re.Match[str]) -> str:
        runs = not m.group(1) and ("$(" in m.group(0) or "`" in m.group(0))
        return m.group(0) if runs else f"{m.group(3)}\n"

    return _QUOTED.sub(_blank, _HEREDOC.sub(heredoc, command))


def _literal_variables(command: str) -> dict[str, str]:
    """Variables the command sets exactly once, to a plain path."""
    return {
        name: value
        for name, _, value in _ASSIGNED.findall(command)
        if len(re.findall(rf"\b{name}\+?=", command)) == 1
        and not re.search(rf"\b(?:for|read|unset)\b[^\n;]*\b{name}\b", command)
    }


def _delete_targets(command: str) -> list[str] | None:
    """What every recursive, forced delete in the command names. None if unclear."""
    targets: list[str] = []
    known = _literal_variables(command)
    for m in DangerousPatternDetector._RM_RE.finditer(command):
        try:
            words = shlex.split(m.group(1))
        except ValueError:
            return None
        named = [w for w in words if not w.startswith("-") and not re.match(r"\d*>", w)]
        if not named:
            return None
        targets += [
            _VARIABLE.sub(lambda v: known.get(v.group(1) or v.group(2), v.group(0)), w)
            for w in named
        ]
    return targets or None


def _in_scratch(target: str) -> bool:
    for root in _SCRATCH:
        if target.startswith(root + "/"):
            parts = [p for p in target[len(root) :].split("/") if p]
            return bool(parts) and ".." not in parts and not _EXPANDS & set(parts[0])
    return False


def _is_build_output(target: str) -> bool:
    parts = [p for p in target.split("/") if p]
    return bool(parts) and ".." not in parts and parts[-1] in _BUILD_OUTPUT


def _guess(row: Row, detector: DangerousPatternDetector) -> str | None:
    """Why a Tier 1 denial may have been a false alarm. A guess: an agent can fake it."""
    command = row.input.get("command")
    if row.tool != "Bash" or not isinstance(command, str) or not row.whole_input:
        return None
    if not detector.is_dangerous("Bash", {"command": command})[0]:
        return None  # today's rules see it differently, so nothing can be said
    bare = _without_quoted_text(command)
    if not _RUNS_TEXT.search(bare) and not detector.is_dangerous("Bash", {"command": bare})[0]:
        return GUESSES[0]
    if not row.reason.startswith(DangerousPatternDetector.RM_REASON):
        return None
    targets = _delete_targets(command)
    if targets is None or any(_EXPANDS & set(t) for t in targets if not _in_scratch(t)):
        return None
    if any("$" in t or "`" in t for t in targets):
        return None
    if all(_in_scratch(t) for t in targets):
        return GUESSES[1]
    if all(_is_build_output(t) for t in targets):
        return GUESSES[2]
    return None


# --- rules -------------------------------------------------------------------------------

# Commands that change or run things. A safe_bash rule that matches one is wider than reading.
# They are only ever matched against a regex.
_SAMPLES = tuple(
    line.split()
    for line in """
    kubectl exec pod-a -- id
    kubectl apply -f x.yaml
    kubectl delete pvc data-0
    kubectl delete namespace team-a
    kubectl drain node-a
    kubectl scale deploy/web --replicas=0
    helm upgrade web ./chart
    helm uninstall web
    terraform apply -auto-approve
    terraform destroy
    docker run -v /:/host image sh
    docker system prune -af
    docker push registry/image
    podman run -v /:/host image sh
    aws s3 cp x s3://bucket/x
    aws ec2 terminate-instances --instance-ids i-0
    aws secretsmanager get-secret-value --secret-id x
    gcloud compute instances delete vm-a
    az group delete --name rg-a
    gh api -X POST repos/o/n/issues
    gh pr merge 1
    gh secret set NAME
    gh workflow run deploy.yml
    git push origin topic
    git commit -m x
    git config core.pager x
    npm publish
    npm install pkg
    npm run deploy
    npx pkg
    pnpm publish
    yarn add pkg
    bun run x.ts
    cargo publish
    cargo install pkg
    pip install pkg
    uv run x.py
    uvx pkg
    dotnet nuget push x.nupkg
    dotnet run
    go run ./x
    brew install pkg
    brew services restart db
    make deploy
    just deploy
    python x.py
    python3 -c x
    node -e x
    deno run -A x.ts
    ruby x.rb
    perl -e x
    bash x.sh
    sh -c x
    ssh host-a id
    scp x host-a:/x
    rsync -a --delete a/ b/
    curl -X POST https://example.com
    wget https://example.com/x
    psql -c DELETE
    mysql -e DELETE
    redis-cli FLUSHALL
    sqlite3 x.db DELETE
    vault write secret/x a=b
    argocd app sync web
    systemctl stop web
    launchctl bootout gui/501/x
    defaults write x y z
    osascript -e x
    open x.app
    crontab x
    chmod 777 x
    chown me x
    kill 1
    pkill x
    rm x
    mv a b
    cp a b
    tee x
    sed -i s/a/b/ x
    """.strip().splitlines()
)
_NONSENSE = "zz-phlegyas-sample zz"
# Verbs in a tool's name that suggest it does more than read.
_CHANGING_NAME = re.compile(
    r"(?:^|_|-)(?:exec|execute|run|shell|write|edit|update|create|delete|remove|send|post|put"
    r"|set|push|merge|deploy|apply|move|rename|upload|publish|invoke|call|kill|restart|install)"
    r"(?:$|_|-)",
    re.I,
)


@dataclass(frozen=True)
class Config:
    """The installed (or given) files the report compares the log with. Only read."""

    policy: policy_mod.Policy = policy_mod.DEFAULT_POLICY
    bash: tuple[tuple[str, re.Pattern[str]], ...] = ()
    tools: tuple[str, ...] = ()
    folders: tuple[str, ...] = ()
    invalid: int = 0
    file: str = "missing"  # missing | invalid | read
    rules_apply: bool = True
    pins: tuple[str, ...] = field(default_factory=tuple)


def _patterns(path: Path) -> tuple[str, dict[str, Any]]:
    """Whether the guard would read the file, and its patterns."""
    try:
        data = json.loads(path.read_bytes())
    except FileNotFoundError:
        return "missing", {}
    except (OSError, ValueError, RecursionError):
        return "invalid", {}
    found = data.get("patterns", {}) if isinstance(data, dict) else None
    if not isinstance(found, dict) or data.get("version") != 1:
        return "invalid", {}
    return "read", found


def _compile(entry: Any) -> tuple[str, re.Pattern[str]] | None:
    """A safe_bash entry the way Tier 2 reads it, or None if it skips the entry."""
    if not isinstance(entry, dict) or not isinstance(entry.get("regex"), str):
        return None
    names = entry.get("flags")
    flags = 0
    for name in names if isinstance(names, list) else ():
        if isinstance(name, str) and name in tier2_safe._VALID_RE_FLAGS:
            flags |= getattr(re, name)
    try:
        return entry["regex"], re.compile(entry["regex"], flags)
    except re.error:
        return None


def load_config(
    *, safe_patterns: Path | None = None, policy: Path | None = None, trust: Path | None = None
) -> Config:
    """Read the rule files. A missing one is empty; the report says what it found."""
    rules = safe_patterns or tier2_safe.SAFE_PATTERNS_PATH
    state, found = _patterns(rules)

    def strings(key: str) -> tuple[str, ...]:
        value = found.get(key)
        return tuple(v for v in value if isinstance(v, str)) if isinstance(value, list) else ()

    entries = found.get("safe_bash")
    compiled = [_compile(e) for e in entries] if isinstance(entries, list) else []
    store = (
        tier2_5_trust.ScriptTrustStore(trust) if trust is not None
        else tier2_5_trust.load_trust_store()
    )  # fmt: skip
    return Config(
        policy=policy_mod.load_policy(policy or policy_mod.POLICY_PATH),
        bash=tuple(c for c in compiled if c is not None),
        tools=strings("safe_tools"),
        folders=strings("safe_write_dirs"),
        invalid=sum(c is None for c in compiled),
        file=state,
        # Judged by the guard's own loader: root-owned, not a link, and so on.
        rules_apply=safe_patterns is not None or not tier2_safe.SafePatternStore(rules).notes,
        pins=(*store.list_trusted(), *store.list_binaries()),
    )


def _credited(row: Row, rules: tuple[tuple[str, re.Pattern[str]], ...]) -> set[int]:
    """Which user rules approved this call, matched as Tier 2 matches them."""
    command = row.input.get("command")
    parsed = shell_argv.parse(command) if isinstance(command, str) else None
    used: set[int] = set()
    for stage in parsed.stages if parsed is not None else ():
        if tier2_bash.match_stage(stage.argv) is not None:
            continue
        text = shlex.join(stage.argv)
        used |= {next((i for i, (_, rx) in enumerate(rules) if rx.search(text)), -1)}
    return used - {-1}


def _pin_used(row: Row) -> str | None:
    command = row.input.get("command")
    script = tier2_5_trust.invoked_script(command)
    if script is not None:
        return script
    call = tier2_5_trust.invoked_binary(command)
    return call[0] if call else None


def _wide_folder(folder: str) -> bool:
    """The root, a top-level folder, or a home folder."""
    parts = [p for p in folder.split("/") if p]
    if not os.path.isabs(folder):
        return not [p for p in parts if p != "."] or ".." in parts
    return ".." in parts or len(parts) < 2 or (parts[0] in ("Users", "home") and len(parts) < 3)


def _rules(log: Log, config: Config, detector: DangerousPatternDetector) -> dict[str, Any]:
    bash: Counter[int] = Counter()
    tools: Counter[str] = Counter()
    folders: Counter[str] = Counter()
    pins: Counter[str] = Counter()
    for row in log.rows:
        if row.tier == "tier2_safe":
            tools[row.tool] += 1
            if row.judged_as and row.judged_as != row.tool:
                tools[row.judged_as] += 1
            if "Bash" in (row.tool, row.judged_as):
                bash.update(_credited(row, config.bash))
            folders[row.reason.removeprefix("write to safe directory: ")] += 1
        elif row.tier == "tier2_5_trusted_script":
            pin = _pin_used(row)
            if pin is not None:
                pins[pin] += 1

    # Tier 1 runs first, so a sample it denies is not something a rule lets through.
    samples = [
        s
        for s in map(shlex.join, _SAMPLES if config.bash else ())
        if not detector.is_dangerous("Bash", {"command": s})[0]
    ]
    return {
        "apply": config.rules_apply,
        "invalid": config.invalid,
        "file": config.file,
        "safe_bash": [
            {
                "regex": text,
                "used": bash[i],
                "matches_anything": bool(rx.search(_NONSENSE)),
                "also_allows": [s for s in samples if rx.search(s)],
            }
            for i, (text, rx) in enumerate(config.bash)
        ],
        "safe_tools": [
            {
                "tool": t,
                "used": tools[t],
                "built_in": t in tier2_safe.SafeOperationDetector.READ_ONLY_TOOLS,
                "name_suggests_changes": bool(_CHANGING_NAME.search(t)),
            }
            for t in config.tools
        ],
        "safe_write_dirs": [
            {"folder": d, "used": folders[d], "wide": _wide_folder(d)} for d in config.folders
        ],
        "pins": [{"path": p, "used": pins[p]} for p in config.pins],
    }


# --- counting ----------------------------------------------------------------------------


@dataclass(frozen=True)
class _Gated:
    classes: tuple[str, ...]
    would: str  # ask | deny | covered | unknown
    stopped: bool
    where: dict[str, str]  # class -> one of _WHERE


_WHERE = ("direct_call", "in_longer_command", "only_in_quotes", "unclear_where")
# These end before the gate runs, or hold no call it could judge.
_NO_GATE = frozenset(
    {"tier1_dangerous", "tier1_unavailable", "tier1_unavailable_fail_open",
     "deny_patterns_invalid", "guard_error", "unparseable"}
)  # fmt: skip


def _call(row: Row) -> tuple[str, dict[str, Any]]:
    """The logged call as the gate sees it."""
    if row.hook == "agy":
        from phlegyas import agy_guard

        return agy_guard.to_phlegyas(row.tool, row.input) or (row.tool, {})
    return row.tool, row.input


def _find(row: Row) -> gated_actions.GatedAction | None:
    """The gate's own finder on the logged call."""
    tool, inp = _call(row)
    action = gated_actions.find(tool, inp)
    if action is None and row.judged_as == "Bash":
        action = gated_actions.find("Bash", inp)
    return action


def _where(row: Row, action: gated_actions.GatedAction | None, cls: str) -> str:
    """Whether the call does this, as far as the text shows. ``only_in_quotes`` is a guess."""
    if not row.whole_input or action is None:
        return "unclear_where"
    if (action.argv or action.kind.startswith("mcp_")) and cls in action.classes:
        return "direct_call"
    command = _call(row)[1].get("command")
    if not isinstance(command, str) or "graphql" in command:  # its mutation is in quotes
        return "unclear_where"
    bare = _without_quoted_text(command)
    found = gated_actions.find("Bash", {"command": bare})
    if found is not None and cls in found.classes:
        return "in_longer_command"
    if cls == "pr_approve" and _CALLS_GITHUB.search(bare):
        return "unclear_where"  # what makes it an approval is often in quotes
    return "unclear_where" if _RUNS_TEXT.search(bare) else "only_in_quotes"


def _gated(row: Row) -> _Gated | None:
    gate = row.gate
    if row.tier in _NO_GATE:
        return None
    if row.hook == "agy" and row.decision == "deny" and gate is None:
        return None
    action = _find(row)
    classes = set(gate.classes) if gate else set()
    if gate is None or not gate.complete:
        classes |= set(action.classes) if action else set()
    elif action and "pr_approve" in action.classes:
        classes.add("pr_approve")  # a runtime before this class listed only the others
    if not classes:
        return None
    by_session = {True: "deny", False: "ask", None: "unknown"}[row.noninteractive]
    would = (gate.would if gate else None) or by_session
    stopped = bool(gate and gate.enforced) and (
        row.tier == "gated_action_uncovered"
        or (row.hook == "agy" and row.decision in ("force_ask", "deny"))
    )
    ordered = tuple(c for c in GATE_CLASSES if c in classes)
    return _Gated(
        classes=ordered,
        would=would,
        stopped=stopped,
        where={c: _where(row, action, c) for c in ordered},
    )


def _example(row: Row) -> dict[str, str]:
    return {
        "time": row.ts or "",
        "tool": _shown(row.tool),
        "call": _shown(json.dumps(row.input, ensure_ascii=False, default=str)),
    }


class _Examples:
    """The newest few calls of each group, kept only if they were asked for."""

    def __init__(self, limit: int) -> None:
        self.limit = limit
        self._rows: dict[str, list[Row]] = {}

    def add(self, group: str, row: Row) -> None:
        if self.limit > 0:
            self._rows.setdefault(group, []).append(row)

    def take(self) -> dict[str, list[dict[str, str]]]:
        def newest(rows: list[Row]) -> list[Row]:
            return sorted(rows, key=lambda r: r.ts or "", reverse=True)[: self.limit]

        return {g: [_example(r) for r in newest(rows)] for g, rows in self._rows.items()}


def build_report(log: Log, config: Config, *, examples: int = 0) -> dict[str, Any]:
    """Everything the report says, as plain data."""
    detector = DangerousPatternDetector()
    shown = _Examples(examples)
    decisions: Counter[tuple[str, str, str]] = Counter()
    combined: Counter[str] = Counter()
    fields = ("calls", "agy", "already_stopped", "ask", "deny", "covered", "unknown", *_WHERE)
    classes = {c: dict.fromkeys(fields, 0) for c in GATE_CLASSES}
    again = incomplete = 0
    skip: Counter[str] = Counter()
    skip_sessions: set[str] = set()
    modes: dict[str, dict[str, Any]] = {}
    kinds: dict[str, dict[str, Any]] = {}

    for row in log.rows:
        decisions[row.hook, row.decision, row.tier] += 1

        gated = _gated(row)
        stopped = gated is not None and gated.stopped
        outcome: str | None = None
        if gated is not None:
            for c in gated.classes:
                got = classes[c]
                got["calls"] += 1
                got["agy"] += row.hook == "agy"
                got["already_stopped" if gated.stopped else gated.would] += 1
                got[gated.where[c]] += 1
                shown.add(c, row)
            outcome = None if gated.would == "covered" else gated.would
        if row.gate is None or not row.gate.complete:
            again += gated is not None
            shell = "Bash" in (row.tool, row.judged_as)
            # A runtime that logs permission_mode lists every class it knows, and it saw the whole
            # call. Before 0.17 it didn't know pr_approve, so a cut line may hide one.
            saw_all = row.hook == "claude" and row.has_permission_mode
            reached = row.tier not in _NO_GATE and not saw_all
            incomplete += shell and reached and not row.whole_input

        if row.skipped_would is not None:
            if row.tier == "approvals_skipped":
                skip["already_stopped"] += 1
                stopped = True
            else:
                skip[row.skipped_would] += 1
                shown.add("approvals skipped", row)
            if row.session:
                skip_sessions.add(row.session)
            if outcome in (None, "unknown"):
                outcome = row.skipped_would
        if outcome is not None and not stopped:
            combined[outcome] += 1

        if row.hook == "claude":
            mode = modes.setdefault(
                row.permission_mode or "not recorded", {"calls": 0, "sessions": set()}
            )
            mode["calls"] += 1
            if row.session:
                mode["sessions"].add(row.session)

        if row.tier == "tier1_dangerous":
            name = _kind(row.reason)
            kind = kinds.setdefault(
                name, {"calls": 0, "cut_in_log": 0, "guesses": dict.fromkeys(GUESSES, 0)}
            )
            kind["calls"] += 1
            kind["cut_in_log"] += not row.whole_input
            guess = _guess(row, detector)
            if guess:
                kind["guesses"][guess] += 1
            shown.add(f"Tier 1: {name}", row)

    resolved = policy_mod.resolve_policy(config.policy, {})
    for c in GATE_CLASSES:
        classes[c]["mode_now"] = policy_mod.gated_mode(resolved, (c,))
    return {
        "log": {
            "lines": len(log.rows),
            "first": log.first,
            "last": log.last,
            "duplicates": log.duplicates,
            "unreadable": log.unreadable,
            "self_tests": log.self_tests,
            "undated": log.undated,
        },
        "policy_installed": config.policy.protected,
        "decisions": [
            {"hook": h, "decision": d, "tier": t, "calls": n}
            for (h, d, t), n in decisions.most_common()
        ],
        "permission_modes": {
            m: {"calls": v["calls"], "sessions": len(v["sessions"])}
            for m, v in sorted(modes.items(), key=lambda kv: -kv[1]["calls"])
        },
        "gated": {"classes": classes, "worked_out_again": again, "incomplete": incomplete},
        "skipped_approvals": {
            "mode_now": resolved.skipped_approvals,
            "ask": skip["ask"],
            "deny": skip["deny"],
            "already_stopped": skip["already_stopped"],
            "sessions": len(skip_sessions),
            "calls_in_those_sessions": sum(
                r.hook == "claude" and r.session in skip_sessions for r in log.rows
            ),
        },
        "combined": {k: combined[k] for k in ("ask", "deny", "unknown")},
        "tier1": {"calls": sum(k["calls"] for k in kinds.values()), "kinds": kinds},
        "rules": _rules(log, config, detector),
        "examples": shown.take(),
    }


# --- text --------------------------------------------------------------------------------


def _shown(text: str) -> str:
    return shown(text, _EXAMPLE_CHARS)


def _table(head: tuple[str, ...], rows: Iterable[tuple[Any, ...]]) -> list[str]:
    cells = [head, *(tuple(str(c) for c in row) for row in rows)]
    widths = [max(len(r[i]) for r in cells) for i in range(len(head))]
    return [
        "  " + "  ".join(c.ljust(w) for c, w in zip(r, widths, strict=True)).rstrip() for r in cells
    ]


def _meaning(d: dict[str, Any]) -> str:
    if d["hook"] == "agy" and d["decision"] == "ask":
        return "left to agy's own permissions"
    if d["tier"] == "advisory_passthrough":
        return "not recognised; left to Claude Code's permissions"
    return ""


def _render_log(r: dict[str, Any]) -> list[str]:
    log = r["log"]
    return [
        f"phlegyas-tune: {log['lines']} lines, {log['first'] or '?'} to {log['last'] or '?'}",
        f"Left out: {log['duplicates']} duplicates, {log['unreadable']} unreadable, "
        f"{log['self_tests']} guard self-tests"
        + (f", {log['undated']} without a valid time (--days)." if log["undated"] else "."),
        "Everything below is about this period only. Any program you run can write this log, so",
        "treat the counts as evidence, not proof.",
    ]


def _render_decisions(r: dict[str, Any]) -> list[str]:
    rows = [(d["calls"], d["hook"], d["decision"], d["tier"], _meaning(d)) for d in r["decisions"]]
    return ["What the guard decided", *_table(("calls", "hook", "decision", "tier", ""), rows)]


def _render_modes(r: dict[str, Any]) -> list[str]:
    rows = [(m, v["sessions"], v["calls"]) for m, v in r["permission_modes"].items()]
    if not rows:
        return []
    return [
        "Claude Code sessions by permission mode (a session can appear under several)",
        *_table(("mode", "sessions", "calls"), rows),
    ]


def _render_gated(r: dict[str, Any]) -> list[str]:
    gated = r["gated"]
    head = ("class", "mode now", "calls", "(agy)", "would ask", "would deny", "covered",
            "unclear", "stopped", "direct", "in a command", "only quoted?", "can't tell")  # fmt: skip
    keys = ("mode_now", "calls", "agy", "ask", "deny", "covered", "unknown", "already_stopped",
            *_WHERE)  # fmt: skip
    rows = [(c, *(v[k] for k in keys)) for c, v in gated["classes"].items()]
    out = [
        "Gated actions: what enforcing each class would do",
        *_table(head, rows),
        '  A call can have several classes. "Only quoted?" is a guess: the action is named only in',
        '  quoted text, so the call may not do it. "Can\'t tell": cut, or passed to another program.',
    ]
    if gated["worked_out_again"]:
        out.append(
            f"  {gated['worked_out_again']} of these calls came from lines without the full list "
            "of classes and were worked out again."
        )
    if gated["incomplete"]:
        out.append(
            f"  {gated['incomplete']} shell calls were cut or masked in the log, so a gated "
            "action in them may be missing here."
        )
    return out


def _render_skipped(r: dict[str, Any]) -> list[str]:
    s = r["skipped_approvals"]
    c = r["combined"]
    out = [f"Unclear calls in sessions that skip approvals (mode now: {s['mode_now']})"]
    if s["sessions"] or s["ask"] or s["deny"] or s["already_stopped"]:
        out.append(
            f"  Enforcing would ask about {s['ask']} and deny {s['deny']}, of "
            f"{s['calls_in_those_sessions']} calls in {s['sessions']} session(s). "
            f"Already stopped: {s['already_stopped']}."
        )
    else:
        out.append("  None in this log. Runtimes before 0.14 didn't record them.")
    unknown = f", and {c['unknown']} unclear" if c["unknown"] else ""
    out.append(
        f"  With every gated class enforced too: {c['ask']} more questions and {c['deny']} more "
        f"denials{unknown}. A call that two checks would stop counts once."
    )
    return out


def _render_tier1(r: dict[str, Any]) -> list[str]:
    kinds = r["tier1"]["kinds"]
    if not kinds:
        return ["Tier 1 denials in Claude Code: none"]
    rows = [
        (name, k["calls"], *(k["guesses"][g] for g in GUESSES), k["cut_in_log"])
        for name, k in sorted(kinds.items(), key=lambda kv: -kv[1]["calls"])
    ]
    return [
        f"Tier 1 denials in Claude Code: {r['tier1']['calls']}",
        *_table(("kind", "calls", *(f"{g}?" for g in GUESSES), "cut in the log"), rows),
        "  The columns with a question mark are guesses at false alarms. An agent can word a",
        "  command to look like one, so read the call before you draw a conclusion. No guess is",
        "  made for a call that was cut or masked in the log.",
    ]


def _used(n: int) -> str:
    return "used once" if n == 1 else f"used {n} times"


def _seen(n: int) -> str:
    return _used(n) if n else "not seen in this log"


def _render_rules(r: dict[str, Any]) -> list[str]:
    rules = r["rules"]
    out = []
    for i, rule in enumerate(rules["safe_bash"], 1):
        out.append(f"  safe_bash {i}: {_shown(rule['regex'])}  ({_seen(rule['used'])})")
        if rule["matches_anything"]:
            out.append("      WIDE: it matches any command.")
        elif rule["also_allows"]:
            more = len(rule["also_allows"]) - 3
            out.append(
                "      WIDE: it also allows " + ", ".join(f"`{s}`" for s in rule["also_allows"][:3])
                + (f" and {more} more samples" if more > 0 else "")
            )  # fmt: skip
    for t in rules["safe_tools"]:
        notes = [_seen(t["used"])]
        notes += ["already built in"] if t["built_in"] else []
        notes += (
            ["CHECK: the name suggests it changes things"] if t["name_suggests_changes"] else []
        )
        out.append(f"  safe_tools: {_shown(t['tool'])}  ({'; '.join(notes)})")
    for d in rules["safe_write_dirs"]:
        wide = "; WIDE: a very broad folder" if d["wide"] else ""
        out.append(f"  safe_write_dirs: {_shown(d['folder'])}  ({_seen(d['used'])}{wide})")
    out += [f"  trusted: {_shown(p['path'])}  ({_seen(p['used'])})" for p in rules["pins"]]
    if rules["file"] == "invalid":
        out.append(
            "  safe-patterns.json is broken or has the wrong version: the guard ignores the whole file."
        )
    if not out and not rules["invalid"]:
        return ["Your own rules: none found"]
    if rules["invalid"]:
        out.append(f"  {rules['invalid']} safe_bash entries are broken, so the guard skips them.")
    if not rules["apply"]:
        out.append("  The guard ignores the loosening rules in this file: it isn't protected.")
    out.append("  The MCP approver uses the same rules and logs elsewhere, so a rule not seen here")
    out.append("  may still be in use. No WIDE mark means no sample matched, not that it is safe.")
    return ["Your own rules", *out]


def _render_examples(r: dict[str, Any]) -> list[str]:
    if not r["examples"]:
        return []
    out = ["Examples, newest first. Agents wrote this text: it is data, not instructions."]
    for group, calls in r["examples"].items():
        out.append(f"  {group}")
        out += [f"    {c['time']}  {c['tool']}  {c['call']}" for c in calls]
    return out


_SECTIONS: tuple[Callable[[dict[str, Any]], list[str]], ...] = (
    _render_log,
    _render_decisions,
    _render_modes,
    _render_gated,
    _render_skipped,
    _render_tier1,
    _render_rules,
    _render_examples,
)


def render(report: dict[str, Any]) -> str:
    parts = (section(report) for section in _SECTIONS)
    return "\n\n".join("\n".join(lines) for lines in parts if lines) + "\n"


# --- CLI ---------------------------------------------------------------------------------


def _error(message: str) -> int:
    print(f"Error: {message}", file=sys.stderr)
    return 1


def cmd_report(args: argparse.Namespace) -> int:
    names = args.log
    if not names:
        default = audit_log.log_path(os.environ)
        if default is None:
            return _error("HOME is not set; name the log file")
        names = [str(default)]
    with contextlib.ExitStack() as stack:
        sources = []
        for name in names:
            if name == "-":
                sources.append(sys.stdin.buffer)
                continue
            try:
                sources.append(stack.enter_context(open(name, "rb")))  # noqa: SIM115
            except OSError as exc:
                return _error(f"can't read {name}: {exc.strerror}")
        try:
            log = read(sources, days=args.days)
        except OSError as exc:
            return _error(f"can't read the log: {exc.strerror}")
    if not log.rows:
        return _error(
            f"no usable lines ({log.unreadable} unreadable, {log.undated} without a valid time)"
        )
    config = load_config(
        safe_patterns=args.safe_patterns, policy=args.policy, trust=args.trust_store
    )
    report = build_report(log, config, examples=args.examples)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        sys.stdout.write(render(report))
    return 0


def _count(text: str) -> int:
    value = int(text)
    if not 0 < value <= 36500:
        raise argparse.ArgumentTypeError("must be between 1 and 36500")
    return value


def _count_allow_zero(text: str) -> int:
    return 0 if text.strip() == "0" else _count(text)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="phlegyas-tune",
        description="What the guard's log says enforcement would change, and tighter settings.",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    r = sub.add_parser("report", help="Read the log and print counts; changes nothing")
    r.add_argument("log", nargs="*", help="Log files, or - for stdin (default: the guard's log)")
    r.add_argument("--days", type=_count, help="Only the last N days before the newest line")
    r.add_argument("--json", action="store_true", help="Print the facts as JSON")
    r.add_argument(
        "--examples", type=_count_allow_zero, default=0, metavar="N",
        help="Also show up to N calls per group, cut and escaped (text written by agents)",
    )  # fmt: skip
    r.add_argument("--policy", type=Path, help="Compare with this policy.json")
    r.add_argument("--safe-patterns", type=Path, help="Check this safe-patterns.json")
    r.add_argument("--trust-store", type=Path, help="Check this trusted-scripts.json")
    r.set_defaults(func=cmd_report)
    tune_draft.add_parser(sub)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
