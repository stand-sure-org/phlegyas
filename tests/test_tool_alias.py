"""
Tool aliases: let the root-owned policy say "this MCP tool runs a shell command"
(or "reads a file"), so Tiers 1, 2 and 2.5 judge its payload as Bash (or Read).

Rules:
1. Aliases live only in the protected policy.json. Agents can write
   safe-patterns.json, and an alias loosens Tier 2, so it must be root-owned.
2. A malformed alias invalidates the whole policy file (fail closed).
3. The aliased field must be a string; otherwise the call is not aliased.
4. Input keys outside the alias's allowed extras (e.g. env, workdir, host,
   elevated) still get Tier 1 but are never auto-approved.
5. Tier 1 also still sees the original call.
"""

import io
import json
import os
from pathlib import Path

import pytest

from phlegyas import guard
from phlegyas.policy import DEFAULT_POLICY, load_policy
from phlegyas.tool_alias import ToolAlias, normalize

pytestmark = pytest.mark.unit

ME = os.getuid()

EXEC = ToolAlias(
    tool="mcp__openclaw__exec",
    as_tool="Bash",
    field="command",
    allowed_extra_fields=frozenset(
        {"title", "awaitResults", "timeoutSeconds", "yieldMs", "pty", "ask"}
    ),
)
READ = ToolAlias(
    tool="mcp__openclaw__read",
    as_tool="Read",
    field="path",
    allowed_extra_fields=frozenset({"optional", "offset", "limit"}),
)
ALIASES = (EXEC, READ)

POLICY_ALIASES = [
    {
        "tool": "mcp__openclaw__exec",
        "as": "Bash",
        "field": "command",
        "allowed_extra_fields": [
            "title",
            "awaitResults",
            "timeoutSeconds",
            "yieldMs",
            "pty",
            "ask",
        ],
    },
    {
        "tool": "mcp__openclaw__read",
        "as": "Read",
        "field": "path",
        "allowed_extra_fields": ["optional", "offset", "limit"],
    },
]


def _write_policy(tmp_path: Path, data) -> Path:
    d = tmp_path / "Phlegyas"
    d.mkdir()
    p = d / "policy.json"
    p.write_text(json.dumps(data))
    os.chmod(p, 0o644)
    os.chmod(d, 0o755)
    return p


# ---------------------------------------------------------------------------
# normalize()
# ---------------------------------------------------------------------------


class TestNormalize:
    def test_unaliased_tool_is_unchanged_and_clean(self):
        assert normalize("Bash", {"command": "ls"}, ALIASES) == ("Bash", {"command": "ls"}, True)

    def test_exec_maps_to_bash_command(self):
        name, data, clean = normalize(
            "mcp__openclaw__exec", {"command": "ls -la", "title": "x"}, ALIASES
        )
        assert (name, data, clean) == ("Bash", {"command": "ls -la"}, True)

    def test_read_maps_path_to_file_path(self):
        name, data, clean = normalize(
            "mcp__openclaw__read", {"path": "/tmp/a.md", "optional": True}, ALIASES
        )
        assert (name, data, clean) == ("Read", {"file_path": "/tmp/a.md"}, True)

    @pytest.mark.parametrize("extra", ["env", "workdir", "host", "elevated", "node", "durable"])
    def test_unlisted_key_maps_but_is_not_clean(self, extra):
        name, data, clean = normalize("mcp__openclaw__exec", {"command": "ls", extra: "x"}, ALIASES)
        assert (name, data, clean) == ("Bash", {"command": "ls"}, False)

    @pytest.mark.parametrize("value", [None, 1, ["ls"], {"cmd": "ls"}])
    def test_non_string_field_is_not_aliased(self, value):
        data = {"command": value}
        assert normalize("mcp__openclaw__exec", data, ALIASES) == (
            "mcp__openclaw__exec",
            data,
            False,
        )

    def test_missing_field_is_not_aliased(self):
        assert normalize("mcp__openclaw__exec", {"title": "x"}, ALIASES)[2] is False


# ---------------------------------------------------------------------------
# policy.json
# ---------------------------------------------------------------------------


class TestPolicyAliases:
    def test_default_policy_has_no_aliases(self):
        assert DEFAULT_POLICY.tool_aliases == ()

    def test_valid_aliases_are_loaded(self, tmp_path):
        p = _write_policy(tmp_path, {"version": 1, "tool_aliases": POLICY_ALIASES})
        pol = load_policy(p, required_uid=ME)
        assert pol.protected is True
        assert pol.tool_aliases == ALIASES

    @pytest.mark.parametrize(
        "bad",
        [
            "not a list",
            [{"tool": "mcp__x__run", "as": "Write", "field": "command"}],  # unsupported target
            [{"tool": "Bash", "as": "Bash", "field": "command"}],  # built-in tool
            [{"tool": "NotebookEdit", "as": "Read", "field": "notebook_path"}],  # not MCP
            [{"tool": "mcp__", "as": "Bash", "field": "command"}],  # bare prefix
            [{"tool": "mcp__x__run", "as": ["Bash"], "field": "command"}],  # unhashable
            [{"tool": "mcp__x__run", "as": {"Bash": 1}, "field": "command"}],  # unhashable
            [{"tool": ["mcp__x__run"], "as": "Bash", "field": "command"}],
            [{"tool": "mcp__x__run", "as": "Bash", "field": ["command"]}],
            [{"tool": "", "as": "Bash", "field": "command"}],
            [{"tool": "mcp__x__run", "as": "Bash", "field": ""}],
            [{"tool": "mcp__x__run", "as": "Bash"}],  # missing field
            [
                {
                    "tool": "mcp__x__run",
                    "as": "Bash",
                    "field": "command",
                    "allowed_extra_fields": "x",
                }
            ],
            [
                {
                    "tool": "mcp__x__run",
                    "as": "Bash",
                    "field": "command",
                    "allowed_extra_fields": [1],
                }
            ],
            [
                {"tool": "mcp__x__run", "as": "Bash", "field": "command"},
                {"tool": "mcp__x__run", "as": "Read", "field": "path"},
            ],  # duplicate tool
            [{"tool": "mcp__x__run", "as": "Bash", "field": "command", "surprise": 1}],
        ],
    )
    def test_malformed_aliases_invalidate_policy(self, tmp_path, bad):
        p = _write_policy(tmp_path, {"version": 1, "tool_aliases": bad})
        pol = load_policy(p, required_uid=ME)
        assert pol.protected is False
        assert pol.tool_aliases == ()


# ---------------------------------------------------------------------------
# guard
# ---------------------------------------------------------------------------


def _run(tool_name, tool_input, *, policy, env=None) -> int:
    raw = json.dumps({"tool_name": tool_name, "tool_input": tool_input})
    return guard.main(stdin=io.StringIO(raw), env=env or {}, policy=policy)


@pytest.fixture
def no_delegation(monkeypatch):
    """Blocking delegation denies, and records that it was reached."""
    from phlegyas import hook_blocking

    reached = []

    def deny(tool_name, input_data, config):
        reached.append(tool_name)
        return 2

    monkeypatch.setattr(hook_blocking, "run_blocking_delegation", deny)
    return reached


ALIASED = DEFAULT_POLICY.replace(tool_aliases=ALIASES)
ALIASED_BLOCKING = ALIASED.replace(approval_mode="blocking")


class TestGuardWithAliases:
    def test_without_alias_exec_payload_is_not_inspected(self):
        """The gap this closes: advisory mode let any openclaw exec through."""
        assert _run("mcp__openclaw__exec", {"command": "rm -rf ~"}, policy=DEFAULT_POLICY) == 0

    def test_tier1_blocks_dangerous_exec(self):
        assert _run("mcp__openclaw__exec", {"command": "rm -rf ~"}, policy=ALIASED) == 2

    def test_tier1_blocks_dangerous_exec_even_with_unlisted_keys(self):
        payload = {"command": "rm -rf ~", "env": {"A": "b"}, "elevated": True}
        assert _run("mcp__openclaw__exec", payload, policy=ALIASED) == 2

    def test_tier2_safe_exec_proceeds_in_blocking_mode(self, no_delegation):
        payload = {"command": "tail -n 20 /Users/me/.openclaw/ipc-inbox.log", "title": "inbox"}
        assert _run("mcp__openclaw__exec", payload, policy=ALIASED_BLOCKING) == 0
        assert no_delegation == []

    def test_unlisted_key_is_not_auto_approved(self, no_delegation):
        payload = {"command": "ls", "host": "node"}
        assert _run("mcp__openclaw__exec", payload, policy=ALIASED_BLOCKING) == 2
        assert no_delegation == ["mcp__openclaw__exec"]

    def test_read_of_plain_file_proceeds_in_blocking_mode(self, no_delegation):
        payload = {"path": "/Users/me/clawd-personal/HEARTBEAT.md", "optional": True}
        assert _run("mcp__openclaw__read", payload, policy=ALIASED_BLOCKING) == 0

    def test_read_of_credential_file_is_not_auto_approved(self, no_delegation):
        payload = {"path": "/Users/me/.ssh/id_rsa"}
        assert _run("mcp__openclaw__read", payload, policy=ALIASED_BLOCKING) == 2
        assert no_delegation == ["mcp__openclaw__read"]

    def test_delegation_sees_original_tool_and_input(self, monkeypatch):
        from phlegyas import hook_blocking

        seen = {}

        def capture(tool_name, input_data, config):
            seen["call"] = (tool_name, input_data)
            return 0

        monkeypatch.setattr(hook_blocking, "run_blocking_delegation", capture)
        payload = {"command": "./deploy.sh staging", "title": "deploy"}
        assert _run("mcp__openclaw__exec", payload, policy=ALIASED_BLOCKING) == 0
        assert seen["call"] == ("mcp__openclaw__exec", payload)


@pytest.fixture
def pinned(monkeypatch):
    """A trust store with one pinned script, matched only as a plain Bash call."""
    from phlegyas import tier2_5_trust

    class Store:
        def is_trusted(self, tool_name, input_data):
            ok = tool_name == "Bash" and input_data == {"command": "/opt/pack/sweep-report.sh"}
            return ok, "pinned" if ok else None

    monkeypatch.setattr(tier2_5_trust, "load_trust_store", lambda: Store())


class TestGuardAliasEdges:
    def test_pinned_script_via_alias_proceeds_in_blocking_mode(self, pinned, no_delegation):
        payload = {"command": "/opt/pack/sweep-report.sh", "awaitResults": True}
        assert _run("mcp__openclaw__exec", payload, policy=ALIASED_BLOCKING) == 0
        assert no_delegation == []

    @pytest.mark.parametrize("extra", [{"env": {"PATH": "/tmp/evil"}}, {"workdir": "/tmp"}])
    def test_pinned_script_with_unlisted_key_is_not_trusted(self, pinned, no_delegation, extra):
        payload = {"command": "/opt/pack/sweep-report.sh", **extra}
        assert _run("mcp__openclaw__exec", payload, policy=ALIASED_BLOCKING) == 2
        assert no_delegation == ["mcp__openclaw__exec"]

    @pytest.mark.parametrize("payload", [{}, {"path": ["/Users/me/.ssh/id_rsa"]}, {"path": 7}])
    def test_read_without_string_path_reaches_delegation(self, no_delegation, payload):
        assert _run("mcp__openclaw__read", payload, policy=ALIASED_BLOCKING) == 2
        assert no_delegation == ["mcp__openclaw__read"]

    def test_unhashable_alias_in_policy_file_does_not_raise(self, tmp_path):
        bad = [{"tool": "mcp__x__run", "as": ["Bash"], "field": "command"}]
        p = _write_policy(tmp_path, {"version": 1, "tool_aliases": bad})
        pol = load_policy(p, required_uid=ME)
        assert pol.protected is False
