"""
S2: security policy comes from a protected policy.json, not from env vars.

Rules (DESIGN v1.2 section 3.2):
1. Absent or unprotected file -> compiled-in defaults + a policy_unprotected note.
2. Env may only tighten: approval mode, signed-decision level, timeouts.
3. Never from env: queue_dir, fail_open, remote_ceiling.
4. Paths/uids are injected in tests; nothing reads them from env.
5. Unknown keys ignored; a wrong type or value for a known key invalidates the file.
"""

import json
import os
from pathlib import Path

import pytest

from phlegyas.policy import (
    DEFAULT_POLICY,
    load_policy,
    resolve_policy,
)

pytestmark = pytest.mark.unit

ME = os.getuid()


def _write_policy(tmp_path: Path, data, *, file_mode=0o644, dir_mode=0o755) -> Path:
    d = tmp_path / "Phlegyas"
    d.mkdir()
    p = d / "policy.json"
    p.write_text(data if isinstance(data, str) else json.dumps(data))
    os.chmod(p, file_mode)
    os.chmod(d, dir_mode)
    return p


VALID = {
    "version": 1,
    "approval_mode": "blocking",
    "approval_mode_noninteractive": "blocking",
    "require_signed_decisions": "enforce",
    "fail_open": False,
    "queue_dir": "/var/tmp/phlegyas-queue",
    "remote_ceiling": "benign",
    "supervisor_timeout_seconds": 30,
    "human_timeout_seconds": 300,
}


# ---------------------------------------------------------------------------
# load_policy: protection
# ---------------------------------------------------------------------------


class TestLoadPolicyProtection:
    def test_absent_file_gives_defaults_and_note(self, tmp_path):
        pol = load_policy(tmp_path / "nope" / "policy.json", required_uid=ME)
        assert pol.protected is False
        assert pol.approval_mode == DEFAULT_POLICY.approval_mode == "advisory"
        assert pol.approval_mode_noninteractive == "blocking"
        assert pol.require_signed_decisions == "warn"
        assert pol.fail_open is False
        assert any(n.startswith("policy_unprotected") for n in pol.notes)

    @pytest.mark.skipif(ME == 0, reason="needs a non-root test user")
    def test_file_not_owned_by_root_is_rejected(self, tmp_path):
        p = _write_policy(tmp_path, VALID)
        pol = load_policy(p)  # default required_uid is root
        assert pol.protected is False
        assert pol.approval_mode == "advisory"
        assert any("owner" in n for n in pol.notes)

    def test_valid_file_owned_by_required_uid_is_loaded(self, tmp_path):
        p = _write_policy(tmp_path, VALID)
        pol = load_policy(p, required_uid=ME)
        assert pol.protected is True
        assert pol.approval_mode == "blocking"
        assert pol.require_signed_decisions == "enforce"
        assert pol.queue_dir == Path("/var/tmp/phlegyas-queue")
        assert pol.remote_ceiling == "benign"
        assert pol.supervisor_timeout_seconds == 30
        assert pol.human_timeout_seconds == 300
        assert pol.notes == ()

    @pytest.mark.parametrize("mode", [0o664, 0o646, 0o666])
    def test_group_or_world_writable_file_rejected(self, tmp_path, mode):
        p = _write_policy(tmp_path, VALID, file_mode=mode)
        pol = load_policy(p, required_uid=ME)
        assert pol.protected is False
        assert pol.approval_mode == "advisory"

    @pytest.mark.parametrize("mode", [0o775, 0o757])
    def test_group_or_world_writable_parent_rejected(self, tmp_path, mode):
        p = _write_policy(tmp_path, VALID, dir_mode=mode)
        pol = load_policy(p, required_uid=ME)
        assert pol.protected is False

    def test_symlinked_policy_rejected(self, tmp_path):
        real = _write_policy(tmp_path, VALID)
        link_dir = tmp_path / "linkdir"
        link_dir.mkdir()
        link = link_dir / "policy.json"
        link.symlink_to(real)
        pol = load_policy(link, required_uid=ME)
        assert pol.protected is False

    def test_tilde_queue_dir_is_expanded(self, tmp_path):
        p = _write_policy(tmp_path, {**VALID, "queue_dir": "~/q"})
        pol = load_policy(p, required_uid=ME)
        assert pol.queue_dir == Path.home() / "q"


# ---------------------------------------------------------------------------
# load_policy: validation
# ---------------------------------------------------------------------------


class TestLoadPolicyValidation:
    @pytest.mark.parametrize(
        "patch",
        [
            {"approval_mode": "yolo"},
            {"approval_mode_noninteractive": "off"},
            {"require_signed_decisions": "maybe"},
            {"fail_open": "false"},  # string, not bool
            {"remote_ceiling": "critical-ish"},
            {"supervisor_timeout_seconds": "60"},
            {"human_timeout_seconds": 0},
            {"human_timeout_seconds": True},
            {"queue_dir": 42},
            {"version": 2},
        ],
    )
    def test_bad_known_value_invalidates_whole_file(self, tmp_path, patch):
        p = _write_policy(tmp_path, {**VALID, **patch})
        pol = load_policy(p, required_uid=ME)
        assert pol.protected is False
        assert pol.approval_mode == "advisory"
        assert pol.require_signed_decisions == "warn"
        assert any("invalid" in n for n in pol.notes)

    def test_unparseable_json_rejected(self, tmp_path):
        p = _write_policy(tmp_path, "{not json")
        pol = load_policy(p, required_uid=ME)
        assert pol.protected is False

    def test_non_object_rejected(self, tmp_path):
        p = _write_policy(tmp_path, "[1, 2]")
        assert load_policy(p, required_uid=ME).protected is False

    def test_unknown_keys_ignored(self, tmp_path):
        p = _write_policy(tmp_path, {**VALID, "future_knob": {"x": 1}})
        pol = load_policy(p, required_uid=ME)
        assert pol.protected is True

    def test_missing_keys_take_defaults(self, tmp_path):
        p = _write_policy(tmp_path, {"version": 1, "require_signed_decisions": "enforce"})
        pol = load_policy(p, required_uid=ME)
        assert pol.protected is True
        assert pol.require_signed_decisions == "enforce"
        assert pol.approval_mode == "advisory"
        assert pol.human_timeout_seconds == 120


# ---------------------------------------------------------------------------
# resolve_policy: env may only tighten
# ---------------------------------------------------------------------------


def _resolve(env, **policy_overrides):
    base = DEFAULT_POLICY.replace(**policy_overrides)
    return resolve_policy(base, env)


class TestApprovalModeResolution:
    def test_interactive_default_is_advisory(self):
        assert _resolve({}).approval_mode == "advisory"

    @pytest.mark.parametrize(
        "env",
        [
            {"CYGNUS_AGENT_ID": "worker-1"},
            {"CYGNUS_WORKFLOW_ID": "wf-1"},
            {"PHLEGYAS_NONINTERACTIVE": "1"},
            {"CLAUDE_CODE_ENTRYPOINT": "sdk-cli"},
            {"CLAUDE_CODE_ENTRYPOINT": "sdk-py"},
        ],
    )
    def test_noninteractive_defaults_to_blocking(self, env):
        r = _resolve(env)
        assert r.noninteractive is True
        assert r.approval_mode == "blocking"

    def test_interactive_entrypoint_is_not_noninteractive(self):
        assert _resolve({"CLAUDE_CODE_ENTRYPOINT": "cli"}).noninteractive is False

    def test_env_can_raise_advisory_to_blocking(self):
        assert _resolve({"PHLEGYAS_APPROVAL_MODE": "blocking"}).approval_mode == "blocking"

    def test_env_cannot_lower_blocking(self):
        r = _resolve({"PHLEGYAS_APPROVAL_MODE": "advisory"}, approval_mode="blocking")
        assert r.approval_mode == "blocking"

    def test_env_cannot_lower_noninteractive_blocking(self):
        r = _resolve({"CYGNUS_AGENT_ID": "w", "PHLEGYAS_APPROVAL_MODE": "advisory"})
        assert r.approval_mode == "blocking"

    def test_policy_may_choose_advisory_for_noninteractive(self):
        r = _resolve({"CYGNUS_AGENT_ID": "w"}, approval_mode_noninteractive="advisory")
        assert r.approval_mode == "advisory"

    def test_env_value_is_case_insensitive(self):
        assert _resolve({"PHLEGYAS_APPROVAL_MODE": "BLOCKING"}).approval_mode == "blocking"


class TestSignedDecisionResolution:
    @pytest.mark.parametrize(
        ("base", "env", "expected"),
        [
            ("off", "warn", "warn"),
            ("off", "enforce", "enforce"),
            ("warn", "enforce", "enforce"),
            ("enforce", "off", "enforce"),
            ("enforce", "warn", "enforce"),
            ("warn", "off", "warn"),
            ("warn", "garbage", "warn"),
        ],
    )
    def test_env_only_raises(self, base, env, expected):
        r = _resolve({"PHLEGYAS_REQUIRE_SIGNED_DECISIONS": env}, require_signed_decisions=base)
        assert r.require_signed_decisions == expected


class TestTimeoutResolution:
    def test_env_may_shorten(self):
        r = _resolve(
            {"PHLEGYAS_SUPERVISOR_TIMEOUT_SECONDS": "10", "PHLEGYAS_HUMAN_TIMEOUT_SECONDS": "30"}
        )
        assert r.supervisor_timeout_seconds == 10
        assert r.human_timeout_seconds == 30

    def test_env_may_not_lengthen(self):
        r = _resolve(
            {
                "PHLEGYAS_SUPERVISOR_TIMEOUT_SECONDS": "9999",
                "PHLEGYAS_HUMAN_TIMEOUT_SECONDS": "9999",
            }
        )
        assert r.supervisor_timeout_seconds == 60
        assert r.human_timeout_seconds == 120

    @pytest.mark.parametrize("bad", ["nope", "0", "-5", "1e9", ""])
    def test_bad_values_ignored(self, bad):
        r = _resolve({"PHLEGYAS_HUMAN_TIMEOUT_SECONDS": bad})
        assert r.human_timeout_seconds == 120


class TestNeverFromEnv:
    def test_queue_dir_env_ignored_and_noted(self):
        r = _resolve({"PHLEGYAS_QUEUE_DIR": "/tmp/evil"})
        assert r.queue_dir == DEFAULT_POLICY.queue_dir
        assert any("PHLEGYAS_QUEUE_DIR" in n for n in r.notes)

    def test_fail_open_env_ignored_and_noted(self):
        r = _resolve({"PHLEGYAS_GUARD_FAIL_OPEN": "1"})
        assert r.fail_open is False
        assert any("PHLEGYAS_GUARD_FAIL_OPEN" in n for n in r.notes)

    def test_remote_ceiling_env_ignored(self):
        r = _resolve({"PHLEGYAS_REMOTE_CEILING": "critical"})
        assert r.remote_ceiling == "moderate_risk"

    def test_policy_notes_carry_through(self, tmp_path):
        pol = load_policy(tmp_path / "missing.json", required_uid=ME)
        r = resolve_policy(pol, {})
        assert any(n.startswith("policy_unprotected") for n in r.notes)


# ---------------------------------------------------------------------------
# hook_blocking uses the resolved policy
# ---------------------------------------------------------------------------


class TestHookUsesPolicy:
    def test_is_blocking_mode_from_resolved_policy(self):
        from phlegyas.hook_blocking import is_blocking_mode

        assert is_blocking_mode(_resolve({"CYGNUS_AGENT_ID": "w"})) is True
        assert is_blocking_mode(_resolve({})) is False

    def test_blocking_config_takes_queue_and_timeouts_from_policy(self, tmp_path):
        from phlegyas.hook_blocking import get_blocking_config

        resolved = _resolve(
            {"PHLEGYAS_QUEUE_DIR": "/tmp/evil", "PHLEGYAS_HUMAN_TIMEOUT_SECONDS": "45"},
            queue_dir=tmp_path,
        )
        config = get_blocking_config(
            resolved, env={"PHLEGYAS_QUEUE_DIR": "/tmp/evil", "CYGNUS_AGENT_ID": "a"}
        )
        assert config.queue_dir == tmp_path
        assert config.human_timeout == 45
        assert config.supervisor_timeout == 60
        assert config.agent_id == "a"

    def test_default_resolution_reads_injected_policy_path(self, tmp_path, monkeypatch):
        from phlegyas import policy as policy_mod

        p = _write_policy(tmp_path, VALID)
        monkeypatch.setattr(policy_mod, "POLICY_PATH", p)
        monkeypatch.setattr(policy_mod, "REQUIRED_UID", ME)
        r = policy_mod.current_policy(env={})
        assert r.approval_mode == "blocking"
        assert r.protected is True
