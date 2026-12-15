"""Tier 1 private deny rules from the root-owned deny-patterns.json.

The public code ships the mechanism; the rules (say, for a private tool) live
only in /Library/Application Support/Phlegyas/deny-patterns.json. A deny list
only tightens, so it applies whoever owns it; an unprotected file is noted.
"""

import json
import os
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


BROKEN = [
    "not json",
    '{"version": 1, "deny": [',
    json.dumps({"version": 2, "deny": [RULE]}),
    json.dumps({"version": 1, "deny": "nope"}),
    json.dumps({"version": 1}),
    json.dumps([RULE]),
    json.dumps({"version": 1, "deny": [{"command": []}]}),
    json.dumps({"version": 1, "deny": [{"command": "mytool"}]}),
    json.dumps({"version": 1, "deny": [{"command": ["", "x"]}]}),
    json.dumps({"version": 1, "deny": [{"command": ["ok", 3]}]}),
    json.dumps({"version": 1, "deny": [RULE, {"command": ["x"], "unless_flags": "-h"}]}),
    json.dumps({"version": 1, "deny": [{"command": ["x"], "reason": 3}]}),
    json.dumps({"version": 1, "deny": [{"command": ["x"], "unless_flag": ["-h"]}]}),
    json.dumps({"version": 1, "deny": [], "extra": 1}),
    json.dumps({"version": 1, "deny": ["mytool"]}),
]


@pytest.fixture
def root_owned(monkeypatch):
    """Treat files owned by this user as root's, so a fallback can qualify."""
    from phlegyas import tier2_safe

    monkeypatch.setattr(tier2_safe, "SAFE_PATTERNS_REQUIRED_UID", os.getuid())


def _write(path, content, mode=0o644):
    path.write_text(content)
    path.chmod(mode)
    return path


@pytest.mark.unit
@pytest.mark.parametrize("content", BROKEN)
def test_malformed_file_is_invalid_not_missing(tmp_path, monkeypatch, content):
    path = _write(tmp_path / "deny-patterns.json", content)
    monkeypatch.setattr(tier1_deny, "DENY_PATTERNS_PATH", path)
    rules = tier1_deny.load_rules()
    assert rules.state == "invalid"
    assert rules.error
    assert not rules.rules  # nothing half-loaded
    assert any(n.startswith("deny_patterns_invalid:") for n in rules.notes)


@pytest.mark.unit
def test_missing_file_is_missing(tmp_path, monkeypatch):
    monkeypatch.setattr(tier1_deny, "DENY_PATTERNS_PATH", tmp_path / "absent.json")
    rules = tier1_deny.load_rules()
    assert (rules.state, rules.rules, rules.notes) == ("missing", [], [])


@pytest.mark.unit
def test_missing_directory_is_missing(tmp_path, monkeypatch):
    monkeypatch.setattr(tier1_deny, "DENY_PATTERNS_PATH", tmp_path / "no" / "deny-patterns.json")
    assert tier1_deny.load_rules().state == "missing"


@pytest.mark.unit
@pytest.mark.skipif(os.geteuid() == 0, reason="root reads anything")
def test_unreadable_file_is_invalid_not_missing(tmp_path, monkeypatch):
    # `sudo install -m 600` leaves a file the guard (running as the user) can't read.
    path = _write(tmp_path / "deny-patterns.json", json.dumps({"version": 1, "deny": [RULE]}), 0)
    monkeypatch.setattr(tier1_deny, "DENY_PATTERNS_PATH", path)
    assert tier1_deny.load_rules().state == "invalid"


@pytest.mark.unit
def test_a_directory_in_place_of_the_file_is_invalid(tmp_path, monkeypatch):
    path = tmp_path / "deny-patterns.json"
    path.mkdir()
    monkeypatch.setattr(tier1_deny, "DENY_PATTERNS_PATH", path)
    assert tier1_deny.load_rules().state == "invalid"


@pytest.mark.unit
def test_valid_file_is_ok(store):
    rules = tier1_deny.load_rules()
    assert rules.state == "ok"
    assert rules.error is None


@pytest.mark.unit
def test_empty_deny_list_and_comment_keys_are_valid(tmp_path, monkeypatch):
    doc = {"version": 1, "_comment": "x", "deny": [dict(RULE, _note="why")]}
    path = _write(tmp_path / "deny-patterns.json", json.dumps(doc))
    monkeypatch.setattr(tier1_deny, "DENY_PATTERNS_PATH", path)
    assert tier1_deny.load_rules().state == "ok"
    _write(path, json.dumps({"version": 1, "deny": []}))
    assert tier1_deny.load_rules().state == "ok"


@pytest.mark.unit
def test_broken_file_falls_back_to_root_owned_previous(tmp_path, monkeypatch, root_owned):
    path = _write(tmp_path / "deny-patterns.json", "{ broken")
    _write(tmp_path / "deny-patterns.prev.json", json.dumps({"version": 1, "deny": [RULE]}))
    monkeypatch.setattr(tier1_deny, "DENY_PATTERNS_PATH", path)
    rules = tier1_deny.load_rules()
    assert rules.state == "fallback"
    assert rules.error
    assert any(n.startswith("deny_patterns_fallback:") for n in rules.notes)
    assert _bash("mytool hooks install-global")[0]  # the previous rules still deny


@pytest.mark.unit
def test_fallback_must_be_root_owned(tmp_path, monkeypatch):
    path = _write(tmp_path / "deny-patterns.json", "{ broken")
    _write(tmp_path / "deny-patterns.prev.json", json.dumps({"version": 1, "deny": [RULE]}))
    monkeypatch.setattr(tier1_deny, "DENY_PATTERNS_PATH", path)
    assert tier1_deny.load_rules().state == "invalid"  # tmp files aren't root's


@pytest.mark.unit
def test_fallback_must_itself_be_valid(tmp_path, monkeypatch, root_owned):
    path = _write(tmp_path / "deny-patterns.json", "{ broken")
    _write(tmp_path / "deny-patterns.prev.json", "also broken")
    monkeypatch.setattr(tier1_deny, "DENY_PATTERNS_PATH", path)
    assert tier1_deny.load_rules().state == "invalid"


@pytest.mark.unit
def test_valid_file_ignores_previous(tmp_path, monkeypatch, root_owned):
    path = _write(tmp_path / "deny-patterns.json", json.dumps({"version": 1, "deny": []}))
    _write(tmp_path / "deny-patterns.prev.json", json.dumps({"version": 1, "deny": [RULE]}))
    monkeypatch.setattr(tier1_deny, "DENY_PATTERNS_PATH", path)
    rules = tier1_deny.load_rules()
    assert (rules.state, rules.rules) == ("ok", [])


@pytest.mark.unit
def test_check_cli(tmp_path, capsys):
    good = _write(tmp_path / "good.json", json.dumps({"version": 1, "deny": [RULE]}))
    bad = _write(tmp_path / "bad.json", json.dumps({"version": 1, "deny": [{"command": []}]}))
    assert tier1_deny.run(["--check", str(good)]) == 0
    assert "1 rule" in capsys.readouterr().out
    assert tier1_deny.run(["--check", str(bad)]) == 1
    assert "deny[0]" in capsys.readouterr().err


@pytest.mark.unit
def test_check_cli_reads_stdin(monkeypatch, capsys):
    import io

    monkeypatch.setattr("sys.stdin", io.TextIOWrapper(io.BytesIO(b"{ nope")))
    assert tier1_deny.run(["--check", "-"]) == 1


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
