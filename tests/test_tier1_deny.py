"""Tier 1 private deny rules from the root-owned deny-patterns.json.

The public code ships the mechanism; the rules (say, for a private tool) live
only in /Library/Application Support/Phlegyas/deny-patterns.json. A deny list
only tightens, so it applies whoever owns it; an unprotected file is noted.
"""

import json
import shlex

import pytest

from phlegyas import tier1_deny
from phlegyas.tier1_dangerous import DangerousPatternDetector

RULE = {
    "command": ["mytool", "hooks", "install-global"],
    "unless_flags": ["--print-commands", "--dry-run", "--help", "-h"],
    "reason": "installing global git hooks needs a human",
}


def _nest(command, shell, depth):
    for _ in range(depth):
        command = f"{shell} -c {shlex.quote(command)}"
    return command


@pytest.fixture
def store(tmp_path, monkeypatch):
    path = tmp_path / "deny-patterns.json"

    def write(rules, version=1):
        path.write_text(json.dumps({"version": version, "deny": rules}))
        return path

    monkeypatch.setattr(tier1_deny, "DENY_PATTERNS_PATH", path)
    write([RULE])
    return write


def _bash(command):
    return DangerousPatternDetector().is_dangerous("Bash", {"command": command})


@pytest.mark.unit
@pytest.mark.parametrize(
    "command",
    [
        "mytool hooks install-global",
        "mytool hooks install-global --yes",
        "/usr/local/bin/mytool hooks install-global",
        "~/go/bin/mytool --verbose hooks install-global",
        "mytool --config /tmp/rg.toml hooks install-global",
        "cd /tmp && mytool hooks install-global",
        "sudo mytool hooks install-global",
        "env CLAUDECODE= mytool hooks install-global",
        "bash -c 'mytool hooks install-global'",
        "echo y | mytool hooks install-global",
        "eval mytool hooks install-global",
        "x=$(mytool hooks install-global)",
        "bash <<'EOF'\nmytool hooks install-global\nEOF",
        "mytool hooks install-global --print-commandsX",
        "RG=mytool; $RG hooks install-global",
        "echo | xargs mytool hooks install-global",
        "find . -maxdepth 0 -exec mytool hooks install-global ';'",
        "MYTOOL hooks install-global",
        "exec mytool hooks install-global",
        "nohup mytool hooks install-global",
        "mytool hooks install-global -- --dry-run",
        _nest("mytool hooks install-global", "bash", 6),
        # Coarse path (too deep to walk): unless_flags match whole words only.
        _nest("mytool hooks install-global --no-dry-run", "bash", 6),
        _nest("mytool hooks install-global --dry-runner", "bash", 6),
        _nest("mytool --host x hooks install-global", "bash", 6),
        _nest("mytool hooks install-global --print-commandsX", "bash", 6),
    ],
)
def test_private_rule_denies(store, command):
    dangerous, reason = _bash(command)
    assert dangerous
    assert "installing global git hooks needs a human" in reason


@pytest.mark.unit
@pytest.mark.parametrize(
    "command",
    [
        "mytool hooks install-global --print-commands",
        "mytool hooks install-global --dry-run",
        "mytool hooks install-global --dry-run=true",
        "mytool hooks install-global -h",
        "mytool hooks doctor",
        "mytool hooks diff",
        "mytool hooks install-repo",
        "mytool install-global hooks",
        "echo 'mytool hooks install-global'",
        "grep -rn 'hooks install-global' docs/",
        "other-tool hooks install-global",
        _nest("mytool hooks install-global --dry-run", "bash", 6),
        _nest("mytool hooks install-global --dry-run=true", "bash", 6),
        _nest("mytool hooks install-global -h", "bash", 6),
    ],
)
def test_private_rule_allows(store, command):
    assert not _bash(command)[0]


@pytest.mark.unit
def test_no_file_means_no_private_rules(tmp_path, monkeypatch):
    monkeypatch.setattr(tier1_deny, "DENY_PATTERNS_PATH", tmp_path / "absent.json")
    assert not _bash("mytool hooks install-global")[0]


@pytest.mark.unit
@pytest.mark.parametrize(
    "content",
    [
        "not json",
        json.dumps({"version": 2, "deny": [RULE]}),
        json.dumps({"version": 1, "deny": "nope"}),
        json.dumps([RULE]),
    ],
)
def test_malformed_file_is_ignored(tmp_path, monkeypatch, content):
    path = tmp_path / "deny-patterns.json"
    path.write_text(content)
    monkeypatch.setattr(tier1_deny, "DENY_PATTERNS_PATH", path)
    assert not _bash("mytool hooks install-global")[0]


@pytest.mark.unit
def test_bad_entries_are_skipped_and_good_ones_kept(store):
    store(
        [
            {"command": []},
            {"command": "mytool"},
            {"command": ["", "x"]},
            {"command": ["ok", 3]},
            RULE,
        ]
    )
    assert _bash("mytool hooks install-global")[0]
    assert not _bash("ok x")[0]


@pytest.mark.unit
def test_rule_without_reason_gets_a_default(store):
    store([{"command": ["frob", "nuke"]}])
    dangerous, reason = _bash("frob nuke --all")
    assert dangerous
    assert "frob nuke" in reason


@pytest.mark.unit
def test_unprotected_file_still_denies_and_says_so(store):
    rules = tier1_deny.load_rules()
    assert rules.rules
    assert any("deny_patterns_unprotected" in n for n in rules.notes)  # tmp file isn't root's


@pytest.mark.unit
def test_unprotected_file_warns_once_at_default_level(store, caplog, monkeypatch):
    monkeypatch.setattr(tier1_deny, "_warned", set())
    caplog.set_level("INFO", logger="phlegyas.tier1_deny")
    for _ in range(3):
        assert _bash("mytool hooks install-global")[0]
    warnings = [
        r
        for r in caplog.records
        if r.levelname == "WARNING" and "deny_patterns_unprotected" in r.getMessage()
    ]
    assert len(warnings) == 1


@pytest.mark.unit
def test_rules_apply_to_other_tools_aliased_as_bash(store):
    # The guard judges an aliased MCP shell tool as Bash; the detector sees "Bash".
    assert _bash("mytool hooks install-global")[0]
    assert not DangerousPatternDetector().is_dangerous("Read", {"file_path": "/tmp/x"})[0]
