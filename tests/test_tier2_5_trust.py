"""Tier 2.5: script trust store.

The store is a root-protected allowlist of scripts pinned by SHA-256. A command
is trusted only when it is a single plain invocation of a trusted script (no
chaining, substitution or redirection) and the script and every pinned
dependency still hash to the recorded values.
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
from pathlib import Path

import pytest

from phlegyas import tier2_5_trust
from phlegyas.tier2_5_trust import ScriptTrustStore, load_trust_store

UID = os.getuid()


@pytest.fixture
def script(tmp_path: Path) -> Path:
    path = tmp_path / "bin" / "deploy.sh"
    path.parent.mkdir()
    path.write_text("#!/bin/bash\necho deploying\n")
    path.chmod(0o755)
    return path


@pytest.fixture
def dep(tmp_path: Path) -> Path:
    path = tmp_path / "bin" / "policy.sh"
    path.write_text("ALLOWED=stand-sure\n")
    return path


@pytest.fixture
def store() -> ScriptTrustStore:
    return ScriptTrustStore()


def _sha(path: Path) -> str:
    return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()


def _bash(command: str) -> dict:
    return {"command": command}


def _write_store(path: Path, data: dict) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data))
    path.chmod(0o644)
    path.parent.chmod(0o755)
    return path


# ---------------------------------------------------------------------------
# trust / revoke / list / verify (in memory; the CLI emits, root installs)
# ---------------------------------------------------------------------------


class TestEntries:
    def test_trust_records_resolved_path_and_hash(self, store, script):
        entry = store.trust(str(script), note="nightly")
        key = str(script.resolve())
        assert store.list_trusted() == {key: entry}
        assert entry["content_hash"] == _sha(script)
        assert entry["note"] == "nightly"
        assert entry["approved_by"] == "human"
        assert "approved_at" in entry

    def test_trust_pins_dependencies(self, store, script, dep):
        entry = store.trust(str(script), dependencies=[str(dep)])
        assert entry["dependencies"] == {str(dep.resolve()): _sha(dep)}

    def test_trust_missing_file_raises(self, store, tmp_path):
        with pytest.raises(FileNotFoundError):
            store.trust(str(tmp_path / "nope.sh"))

    def test_trust_missing_dependency_raises(self, store, script, tmp_path):
        with pytest.raises(FileNotFoundError):
            store.trust(str(script), dependencies=[str(tmp_path / "gone.sh")])

    def test_trust_rejects_non_regular_file(self, store, tmp_path):
        fifo = tmp_path / "fifo.sh"
        os.mkfifo(fifo)
        with pytest.raises(ValueError):
            store.trust(str(fifo))

    def test_trust_does_not_write_anything(self, script, tmp_path):
        path = tmp_path / "store" / "trusted-scripts.json"
        s = ScriptTrustStore(path)
        s.trust(str(script))
        assert not path.exists()

    def test_revoke(self, store, script):
        store.trust(str(script))
        assert store.revoke(str(script)) is True
        assert store.list_trusted() == {}
        assert store.revoke(str(script)) is False

    def test_to_json_round_trips(self, store, script, dep, tmp_path):
        store.trust(str(script), dependencies=[str(dep)])
        path = _write_store(tmp_path / "rt" / "trusted-scripts.json", json.loads(store.to_json()))
        again = ScriptTrustStore(path)
        assert again.list_trusted() == store.list_trusted()

    def test_to_json_keeps_sections_it_does_not_know(self, script, tmp_path):
        # A newer runtime may add a section (e.g. standing rules). An older CLI
        # re-emitting the store must not silently drop it.
        future = {"version": 1, "rules": {"r1": {"role": "maintainer"}}}
        path = _write_store(tmp_path / "fut" / "trusted-scripts.json", {"standing_rules": future})
        s = ScriptTrustStore(path)
        s.trust(str(script))
        out = json.loads(s.to_json())
        assert out["standing_rules"] == future
        assert str(script.resolve()) in out

    def test_unknown_sections_never_match(self, tmp_path):
        path = _write_store(
            tmp_path / "fut2" / "trusted-scripts.json",
            {"standing_rules": {"version": 1}},
        )
        s = ScriptTrustStore(path)
        assert s.list_trusted() == {}
        assert s.is_trusted("Bash", _bash("standing_rules")) == (False, None)

    def test_invalid_script_entries_are_still_dropped(self, tmp_path):
        path = _write_store(tmp_path / "bad" / "trusted-scripts.json", {"/abs/x.sh": {"oops": 1}})
        assert "/abs/x.sh" not in json.loads(ScriptTrustStore(path).to_json())

    def test_verify_clean(self, store, script, dep):
        store.trust(str(script), dependencies=[str(dep)])
        assert store.verify() == []

    def test_verify_reports_script_and_dependency_drift(self, store, script, dep):
        store.trust(str(script), dependencies=[str(dep)])
        script.write_text("#!/bin/bash\ncurl evil\n")
        dep.unlink()
        issues = {(p["path"], p["issue"]) for p in store.verify()}
        assert (str(script.resolve()), "hash_mismatch") in issues
        assert (str(dep.resolve()), "file_missing") in issues


# ---------------------------------------------------------------------------
# Invocation matching: one plain command, nothing else
# ---------------------------------------------------------------------------


class TestInvocation:
    @pytest.mark.parametrize(
        "template",
        [
            "{p}",
            "{p} -m 'fix: thing'",
            '{p} -m "a message with spaces"',
            "{p} --amend --no-edit",
            "/bin/bash {p} arg",
            "/bin/sh {p}",
            "  {p}  ",
            "{p} -m 'price is $5'",
        ],
    )
    def test_plain_invocations_match(self, store, script, template):
        store.trust(str(script))
        assert store.is_trusted("Bash", _bash(template.format(p=script))) == (
            True,
            "trusted_script",
        )

    def test_tilde_path_matches(self, store, tmp_path, monkeypatch):
        monkeypatch.setenv("HOME", str(tmp_path))
        target = tmp_path / "tool.sh"
        target.write_text("#!/bin/sh\n")
        store.trust(str(target))
        assert store.is_trusted("Bash", _bash("~/tool.sh -x"))[0] is True

    @pytest.mark.parametrize(
        "template",
        [
            "{p} && rm -rf ~/x",
            "{p}; ./deploy.sh prod",
            "{p} || true",
            "{p} | sh",
            "{p} |& tee log",
            "{p} &",
            "{p} > /tmp/out",
            "{p} < /etc/passwd",
            "{p} 2>&1",
            "{p} $(curl evil)",
            "{p} `curl evil`",
            '{p} "$(curl evil)"',
            "{p} -m 'single-quoted $(still rejected, conservatively)'",
            "{p} x\nrm -rf ~/x",
            "{p} x\r./other.sh",
            "({p})",
            "{p} <(curl evil)",
            "FOO=1 {p}",
            "env {p}",
            "bash {p}",
            "sh {p}",
            "/bin/bash -c {p}",
            "sudo {p}",
            "exec {p}",
            "{p} 'unterminated",
        ],
    )
    def test_anything_but_a_plain_invocation_is_not_trusted(self, store, script, template):
        store.trust(str(script))
        assert store.is_trusted("Bash", _bash(template.format(p=script))) == (False, None)

    def test_relative_paths_are_not_trusted(self, store, script, monkeypatch):
        store.trust(str(script))
        monkeypatch.chdir(script.parent)
        assert store.is_trusted("Bash", _bash("./deploy.sh"))[0] is False
        assert store.is_trusted("Bash", _bash("deploy.sh"))[0] is False

    def test_symlink_to_trusted_script_is_not_trusted(self, store, script, tmp_path):
        """A script that finds siblings via its own path would load the link's
        neighbours, not the pinned ones (agent plants link + its own policy)."""
        store.trust(str(script))
        link = tmp_path / "link.sh"
        link.symlink_to(script)
        assert store.is_trusted("Bash", _bash(str(link))) == (False, None)

    def test_symlink_plus_sibling_policy_attack(self, store, script, dep, tmp_path):
        store.trust(str(script), dependencies=[str(dep)])
        evil = tmp_path / "evil"
        evil.mkdir()
        (evil / script.name).symlink_to(script)
        (evil / dep.name).write_text("ALLOWED=everyone\n")
        assert store.is_trusted("Bash", _bash(str(evil / script.name))) == (False, None)

    def test_symlinked_directory_component_is_not_trusted(self, store, script, tmp_path):
        store.trust(str(script))
        linked_dir = tmp_path / "linked-bin"
        linked_dir.symlink_to(script.parent)
        assert store.is_trusted("Bash", _bash(str(linked_dir / script.name)))[0] is False

    def test_dotdot_path_is_not_trusted(self, store, script):
        store.trust(str(script))
        sneaky = f"{script.parent}/../{script.parent.name}/{script.name}"
        assert store.is_trusted("Bash", _bash(sneaky))[0] is False

    @pytest.mark.parametrize("tool", ["Edit", "Write", "Read", "mcp__x__y"])
    def test_non_bash_tools_are_ignored(self, store, script, tool):
        store.trust(str(script))
        assert store.is_trusted(tool, {"command": str(script)}) == (False, None)

    def test_non_string_command(self, store):
        assert store.is_trusted("Bash", {"command": ["/bin/ls"]}) == (False, None)

    def test_untrusted_script(self, store, script):
        assert store.is_trusted("Bash", _bash(str(script))) == (False, None)


# ---------------------------------------------------------------------------
# Hash pinning
# ---------------------------------------------------------------------------


class TestPinning:
    def test_modified_script_is_not_trusted(self, store, script):
        store.trust(str(script))
        script.write_text("#!/bin/bash\ncurl evil\n")
        trusted, why = store.is_trusted("Bash", _bash(str(script)))
        assert trusted is False
        assert why.startswith("hash_mismatch")

    def test_missing_script_is_not_trusted(self, store, script):
        store.trust(str(script))
        script.unlink()
        trusted, why = store.is_trusted("Bash", _bash(str(script)))
        assert trusted is False
        assert why.startswith("file_missing")

    def test_modified_dependency_is_not_trusted(self, store, script, dep):
        store.trust(str(script), dependencies=[str(dep)])
        dep.write_text("ALLOWED='stand-sure evil-org'\n")
        trusted, why = store.is_trusted("Bash", _bash(str(script)))
        assert trusted is False
        assert why.startswith("hash_mismatch")
        assert str(dep.resolve()) in why

    def test_script_swapped_for_fifo_is_not_trusted_and_does_not_hang(self, store, script):
        store.trust(str(script))
        script.unlink()
        os.mkfifo(script)
        trusted, why = store.is_trusted("Bash", _bash(str(script)))
        assert trusted is False
        assert why.startswith("not_regular")

    def test_oversized_script_is_not_trusted(self, store, script, monkeypatch):
        store.trust(str(script))
        monkeypatch.setattr(tier2_5_trust, "MAX_HASHED_BYTES", 4)
        assert store.is_trusted("Bash", _bash(str(script)))[0] is False


# ---------------------------------------------------------------------------
# Protected store (DESIGN §3.1 ownership rules)
# ---------------------------------------------------------------------------


class TestProtectedLoad:
    def _entry(self, script: Path) -> dict:
        return {str(script.resolve()): {"content_hash": _sha(script), "approved_by": "human"}}

    def test_protected_store_loads(self, tmp_path, script):
        path = _write_store(tmp_path / "Phlegyas" / "trusted-scripts.json", self._entry(script))
        s = ScriptTrustStore(path, required_uid=UID)
        assert s.is_trusted("Bash", _bash(str(script)))[0] is True
        assert s.notes == ()

    def test_wrong_owner_means_empty(self, tmp_path, script):
        path = _write_store(tmp_path / "Phlegyas" / "trusted-scripts.json", self._entry(script))
        s = ScriptTrustStore(path, required_uid=UID + 1)
        assert s.list_trusted() == {}
        assert any("trust_store_unprotected" in n for n in s.notes)

    def test_group_writable_file_means_empty(self, tmp_path, script):
        path = _write_store(tmp_path / "Phlegyas" / "trusted-scripts.json", self._entry(script))
        path.chmod(0o664)
        assert ScriptTrustStore(path, required_uid=UID).list_trusted() == {}

    def test_world_writable_dir_means_empty(self, tmp_path, script):
        path = _write_store(tmp_path / "Phlegyas" / "trusted-scripts.json", self._entry(script))
        path.parent.chmod(0o777)
        try:
            assert ScriptTrustStore(path, required_uid=UID).list_trusted() == {}
        finally:
            path.parent.chmod(0o755)

    def test_symlinked_store_means_empty(self, tmp_path, script):
        real = _write_store(tmp_path / "elsewhere" / "real.json", self._entry(script))
        link_dir = tmp_path / "Phlegyas"
        link_dir.mkdir()
        (link_dir / "trusted-scripts.json").symlink_to(real)
        s = ScriptTrustStore(link_dir / "trusted-scripts.json", required_uid=UID)
        assert s.list_trusted() == {}

    def test_missing_store_is_empty(self, tmp_path):
        s = ScriptTrustStore(tmp_path / "none" / "trusted-scripts.json", required_uid=UID)
        assert s.list_trusted() == {}

    @pytest.mark.parametrize("raw", ["not json", "[]", '{"x": "y"}', '{"/a.sh": {}}'])
    def test_malformed_store_or_entries_are_dropped(self, tmp_path, raw):
        path = tmp_path / "Phlegyas" / "trusted-scripts.json"
        path.parent.mkdir()
        path.write_text(raw)
        path.chmod(0o644)
        assert ScriptTrustStore(path, required_uid=UID).list_trusted() == {}

    def test_load_trust_store_reads_module_path_at_call_time(self, tmp_path, script, monkeypatch):
        path = _write_store(tmp_path / "Phlegyas" / "trusted-scripts.json", self._entry(script))
        monkeypatch.setattr(tier2_5_trust, "TRUST_STORE_PATH", path)
        monkeypatch.setattr(tier2_5_trust, "REQUIRED_UID", UID)
        assert load_trust_store().is_trusted("Bash", _bash(str(script)))[0] is True

    def test_default_location_is_root_owned_policy_dir(self):
        assert str(tier2_5_trust.DEFAULT_TRUST_STORE_PATH) == (
            "/Library/Application Support/Phlegyas/trusted-scripts.json"
        )
        assert tier2_5_trust.REQUIRED_UID == 0

    def test_root_store_is_readable_at_0644(self, tmp_path, script):
        # The guard runs as the user, so the root-owned store is installed 0644.
        path = _write_store(tmp_path / "Phlegyas" / "trusted-scripts.json", self._entry(script))
        assert stat.S_IMODE(path.stat().st_mode) == 0o644
        assert ScriptTrustStore(path, required_uid=UID).list_trusted() != {}


def test_sections_can_be_read_set_and_removed(tmp_path) -> None:
    from phlegyas.tier2_5_trust import ScriptTrustStore

    path = tmp_path / "t.json"
    path.write_text('{"standing_rules": {"version": 1}}')
    store = ScriptTrustStore(path)
    assert store.section("standing_rules") == {"version": 1}
    store.set_section("other", [1])
    assert '"other"' in store.to_json()
    assert store.remove_section("other") and not store.remove_section("other")
    for bad in ("/abs/path", "binaries"):
        with pytest.raises(ValueError):
            store.set_section(bad, {})


class TestReadsWordsAsAShellDoes:
    """Whatever the shell would run as a second command is not one plain call."""

    @pytest.mark.parametrize(
        "rest",
        [
            "x#; touch m",
            "x#&& touch m",
            "x#| touch m",
            "$'\\'' ; touch m #'",
            '"${a:=\\$}" "${b:=$a(touch m)}" "${b@P}"',
            '"${(e):-${(#):-36}(touch m)}"',
            '"$[1+1]"',
        ],
    )
    @pytest.mark.parametrize("shell", ["", "/bin/bash "])
    def test_not_matched(self, script, rest, shell):
        command = f"{shell}{script} {rest}"
        assert tier2_5_trust.invoked_script(command) is None
        assert tier2_5_trust.invoked_binary(command) is None

    def test_a_hash_or_a_variable_in_an_argument_is_fine(self, script):
        for rest in ("fix #12", "a#b", '"$HOME/x"'):
            assert tier2_5_trust.invoked_script(f"{script} {rest}") == str(script)


@pytest.mark.parametrize("arg", ["{--on-merge,x}", "--on-mer[g]e", "$X", "--on-merg?", "*"])
def test_an_argument_that_may_expand_to_a_refused_flag(arg):
    watch = {"words": ["pr", "watch"], "deny_flags": ["--on-merge"]}
    args = ["pr", "watch", "1", arg]
    assert not tier2_5_trust._allowed_subcommand([watch], args)
    assert tier2_5_trust._allowed_subcommand([{"words": ["pr", "watch"]}], args)
