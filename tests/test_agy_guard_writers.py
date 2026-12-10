"""
phlegyas.agy_guard: denials for commands an agy allowlist entry would let through.

agy matches ``command(awk)`` and ``command(sort)`` by prefix, and a pipeline
only needs its first command allow-listed. So an allowlist written for "read
and filter" can still run an awk program that shells out, or a sort that
writes a file. These calls get ``deny``; everything else is unchanged.

A pinned (Tier 2.5) script whose content no longer matches its pin is also
denied: the allowlist entry was granted to the pinned content, not to
whatever is at that path now.
"""

import io
import json

import pytest

from phlegyas import agy_guard
from phlegyas.policy import DEFAULT_POLICY
from phlegyas.tier2_5_trust import ScriptTrustStore


def bash(cmd):
    return json.dumps(
        {
            "toolCall": {"id": "t", "name": "run_command", "args": {"CommandLine": cmd}},
            "hookEventName": "PreToolUse",
            "cwd": "/Users/me/project",
        }
    )


def decision(cmd):
    out = io.StringIO()
    agy_guard.main(stdin=io.StringIO(bash(cmd)), stdout=out, env={}, policy=DEFAULT_POLICY)
    return json.loads(out.getvalue())


@pytest.fixture(autouse=True)
def empty_trust_store(monkeypatch):
    monkeypatch.setattr(agy_guard, "_load_trust_store", ScriptTrustStore)


# --- awk ------------------------------------------------------------------


@pytest.mark.parametrize(
    "cmd",
    [
        "awk 'BEGIN { system(\"id\") }'",
        "awk 'BEGIN{system (\"id\")}'",
        "gawk '{ system($0) }' cmds.txt",
        "/usr/bin/awk 'BEGIN { system(\"id\") }'",
        "mawk 'BEGIN { \"id\" | getline x; print x }'",
        "nawk '{ getline line < \"/etc/hosts\" }' f",
        "awk '{ print $0 | \"sh\" }' f",
        "awk '{ print $0 |& \"sh\" }' f",
        "awk '{ print > \"out.txt\" }' f",
        "awk '{ print $1 >> \"out.txt\" }' f",
        'awk \'{ printf "%s\\n", $1 > "/tmp/x" }\' f',
        "awk -f prog.awk data",
        "awk --file=prog.awk data",
        "gawk -i inplace '{ print }' f",
        "gawk --include lib data",
        "gawk -E prog.awk",
        # gawk indirect call: the function name is only a string.
        'gawk \'BEGIN { f = "system"; @f("id") }\'',
        'gawk \'BEGIN { f = "system"; @ f ("id") }\'',
        # Reached through a pipeline, a wrapper or a nested shell.
        "ps -Ao comm | awk '{ system($1) }'",
        "log show --last 5m | grep x | awk 'BEGIN{system(\"id\")}'",
        "xargs awk 'BEGIN{system(\"id\")}'",
        "env LC_ALL=C awk 'BEGIN{system(\"id\")}'",
        "LC_ALL=C awk 'BEGIN{system(\"id\")}'",
        "find . -name '*.log' -exec awk 'BEGIN{system(\"id\")}' {} ;",
        "bash -c \"awk 'BEGIN{system(1)}'\"",
        "sh -c 'ls; awk \"BEGIN{system(1)}\"'",
        # Unparseable (unbalanced quote) but clearly awk with system().
        'awk \'BEGIN{system("id")}',
    ],
)
def test_awk_that_can_run_or_write_is_denied(cmd):
    result = decision(cmd)
    assert result["decision"] == "deny", cmd
    assert "awk" in result["reason"]


@pytest.mark.parametrize(
    "cmd",
    [
        "awk '{ print $1 }' f",
        "awk -F: '$3 > 500 { print $1 }' /etc/passwd",
        'awk \'$1 == "a" || $2 == "b"\' f',
        "awk -v n=3 'NR <= n' f",
        "ps -Ao pid,pcpu,comm | awk '$2 > 10.0'",
        "log show --last 5m | awk '/error/ { n++ } END { print n }'",
        "awk 'BEGIN { if (1 > 0) print \"yes\" }'",
        # Mentions of awk that do not run it.
        "grep -o 'awk system(' notes.md",
        "echo awk",
        "ls /usr/bin/awk",
    ],
)
def test_read_only_awk_still_defers_to_agy(cmd):
    assert decision(cmd)["decision"] == "ask", cmd


# --- sort -----------------------------------------------------------------


@pytest.mark.parametrize(
    "cmd",
    [
        "sort -o out.txt in.txt",
        "sort -oout.txt in.txt",
        "sort -uo out.txt in.txt",
        "sort -n -o out.txt in.txt",
        "sort --output=out.txt in.txt",
        "sort --output out.txt in.txt",
        "sort --compress-program=sh big.txt",
        "/usr/bin/sort -o out.txt in.txt",
        "ps -Ao comm | sort -o out.txt",
        "xargs sort -o out.txt",
    ],
)
def test_sort_that_writes_or_runs_is_denied(cmd):
    result = decision(cmd)
    assert result["decision"] == "deny", cmd
    assert "sort" in result["reason"]


@pytest.mark.parametrize(
    "cmd",
    [
        "sort in.txt",
        "sort -rn -k2 in.txt",
        "ps -Ao pcpu,comm | sort -rn | head -n 5",
        "sort -t: -k3 -n /etc/passwd",
        # -o belongs to grep here, not sort.
        "grep -o sort notes.md",
        "echo sort -o x",
    ],
)
def test_read_only_sort_still_defers_to_agy(cmd):
    assert decision(cmd)["decision"] == "ask", cmd


# --- pinned scripts -------------------------------------------------------


@pytest.fixture
def pinned(tmp_path, monkeypatch):
    script = tmp_path / "query.sh"
    script.write_text("#!/bin/sh\necho ok\n")
    path = str(script.resolve())
    store = ScriptTrustStore()
    store.trust(path)
    monkeypatch.setattr(agy_guard, "_load_trust_store", lambda: store)
    return script, path


def test_pinned_script_that_still_matches_defers_to_agy(pinned):
    _script, path = pinned
    assert decision(f"{path} --since 5m")["decision"] == "ask"


def test_pinned_script_that_changed_is_denied(pinned):
    script, path = pinned
    script.write_text("#!/bin/sh\necho changed\n")
    result = decision(f"{path} --since 5m")
    assert result["decision"] == "deny"
    assert "pinned" in result["reason"]
    assert path not in result["reason"], "reasons never quote arguments"


def test_pinned_script_that_vanished_is_denied(pinned):
    script, path = pinned
    script.unlink()
    assert decision(path)["decision"] == "deny"


def test_unpinned_script_defers_to_agy(tmp_path, pinned):
    other = tmp_path / "other.sh"
    other.write_text("#!/bin/sh\n")
    assert decision(str(other.resolve()))["decision"] == "ask"


def test_trust_store_failure_fails_closed(monkeypatch):
    def boom():
        raise RuntimeError("store exploded")

    monkeypatch.setattr(agy_guard, "_load_trust_store", boom)
    assert decision("/opt/x/query.sh")["decision"] == "deny"


# --- ordering -------------------------------------------------------------


def test_tier1_still_wins(monkeypatch):
    assert "Tier 1" in decision("rm -rf /")["reason"]


def test_deny_beats_credential_prompt():
    """A writer that also names a secret is denied, not merely prompted."""
    assert decision("awk '{ print > \"x\" }' ~/.aws/credentials")["decision"] == "deny"


def test_other_tools_are_untouched():
    out = io.StringIO()
    raw = json.dumps(
        {"toolCall": {"name": "read_file", "args": {"Path": "/Users/me/project/sort -o"}}}
    )
    agy_guard.main(stdin=io.StringIO(raw), stdout=out, env={}, policy=DEFAULT_POLICY)
    assert json.loads(out.getvalue())["decision"] == "ask"
