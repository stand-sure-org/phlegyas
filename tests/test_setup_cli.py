"""phlegyas-setup: inspection, the order of steps, and what it refuses to do."""

from __future__ import annotations

import json
import os
import re
import shlex
import subprocess
from pathlib import Path

import pytest

from phlegyas import setup_cli
from phlegyas.policy import DEFAULT_POLICY, load_policy
from phlegyas.setup_cli import HELPERS, STANZA, Finding, Machine, SetupError

ROOT = Path(__file__).resolve().parent.parent
COMMIT = "a" * 40
OTHER = "b" * 40
FILES = {name: (ROOT / name).read_bytes() for name in (*HELPERS, STANZA)}


@pytest.fixture
def m(tmp_path: Path) -> Machine:
    home = tmp_path / "home"
    home.mkdir()
    return Machine(
        home=home,
        base=tmp_path / "Phlegyas",
        claude=tmp_path / "ClaudeCode",
        managed_prefs=tmp_path / "Prefs",
        owner_uid=os.getuid(),
    )


@pytest.fixture(autouse=True)
def fakes(monkeypatch, m):
    """No network, no build, and a guard that works. Tests override what they need."""
    built: list[str] = []
    monkeypatch.setattr(setup_cli.sys, "platform", "darwin")
    monkeypatch.setattr(setup_cli.os, "geteuid", lambda: 501)
    monkeypatch.setattr(
        setup_cli, "fetch_source", lambda m, ref: (Path("/src"), ref or "9.9.9", COMMIT)
    )
    monkeypatch.setattr(
        setup_cli, "files_at", lambda repo, commit, paths: {p: _file(m, p) for p in paths}
    )
    monkeypatch.setattr(setup_cli, "build", lambda repo, commit: built.append(commit))
    monkeypatch.setattr(
        setup_cli, "check_guard_blocks", lambda m: Finding("guard blocks", True, "fake")
    )
    return built


def _file(m: Machine, name: str) -> bytes:
    """The shipped files, with the launcher path pointed at the test tree."""
    data = FILES[name]
    if name == STANZA:
        shipped = str(Machine().launcher)
        assert shipped.encode() in data
        data = data.replace(shipped.encode(), str(m.launcher).encode())
    return data


def _mkdir(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    path.chmod(0o755)
    return path


def _put(path: Path, data: bytes | str | dict) -> Path:
    _mkdir(path.parent)
    if isinstance(data, dict):
        data = json.dumps(data)
    path.write_bytes(data.encode() if isinstance(data, str) else data)
    path.chmod(0o644)
    return path


def _install_runtime(m: Machine, commit: str = COMMIT) -> None:
    release = m.base / "runtime" / "releases" / f"9.9.9-{commit[:8]}"
    for folder in (m.base, m.base / "runtime", release.parent, release, release / "bin"):
        _mkdir(folder)
    _put(release / ".phlegyas-release-ok", commit + "\n")
    m.runtime.unlink(missing_ok=True)
    m.runtime.symlink_to(f"releases/{release.name}")


def _install_helpers(m: Machine) -> None:
    _mkdir(m.base)
    for name in HELPERS:
        _put(m.libexec / Path(name).name, _file(m, name))


def _install_policy(m: Machine) -> None:
    _mkdir(m.base)
    _put(m.policy, setup_cli.POLICY)


def _install_all_but_settings(m: Machine) -> None:
    _install_runtime(m)
    _install_helpers(m)
    _install_policy(m)


def _run(m: Machine, *args: str) -> int:
    return setup_cli.main(list(args), machine=m)


def _commands(out: str) -> list[list[str]]:
    return [shlex.split(line) for line in out.splitlines() if line.startswith("  sudo ")]


class TestFreshMachine:
    def test_first_run_builds_and_prints_everything_but_the_hook(self, m, fakes, capsys):
        assert _run(m) == 0
        out = capsys.readouterr().out
        assert fakes == [COMMIT]
        targets = [c[-1] for c in _commands(out)]
        assert targets == [
            str(m.base),
            str(m.libexec),
            f"{m.libexec}/",
            str(m.staged),
            str(m.policy),
        ]
        assert "managed-settings" not in out
        assert "run phlegyas-setup again" in out

    def test_changes_nothing_outside_its_own_folder(self, m, capsys):
        _run(m)
        assert not m.base.exists() and not m.claude.exists()
        assert [p.name for p in m.home.iterdir()] == [".phlegyas"]

    def test_drafts_are_private(self, m):
        _run(m)
        assert (m.work / "setup").stat().st_mode & 0o777 == 0o700

    def test_check_reports_every_problem_and_writes_nothing(self, m, capsys):
        assert _run(m, "--check") == 1
        assert capsys.readouterr().out.count("PROBLEM") == 4
        assert not m.work.exists()

    def test_never_runs_sudo(self, m, monkeypatch):
        def refuse(*args, **kwargs):
            raise AssertionError(f"ran {args}")

        monkeypatch.setattr(setup_cli.subprocess, "run", refuse)
        assert _run(m) == 0


class TestLastStep:
    def test_prints_the_drop_in_once_the_guard_works(self, m, capsys):
        _install_all_but_settings(m)
        assert _run(m) == 0
        commands = _commands(capsys.readouterr().out)
        assert commands[-1][-2:] == [str(m.work / "setup" / m.drop_in.name), str(m.drop_in)]

    def test_never_prints_it_when_the_guard_does_not_block(self, m, monkeypatch, capsys):
        _install_all_but_settings(m)
        monkeypatch.setattr(
            setup_cli, "check_guard_blocks", lambda m: Finding("guard blocks", False, "exit 0")
        )
        assert _run(m) == 1
        captured = capsys.readouterr()
        assert "sudo" not in captured.out and "doesn't work yet" in captured.err

    def test_lists_the_hooks_it_turns_off_and_waits(self, m, capsys):
        _install_all_but_settings(m)
        hook = {"hooks": [{"type": "command", "command": "my-push-guard.sh"}]}
        _put(
            m.home / ".claude" / "settings.json",
            {"hooks": {"PreToolUse": [hook]}, "statusLine": {"type": "command"}},
        )
        _put(
            m.home / ".claude/plugins/cache/a/b/1/hooks/hooks.json",
            {"hooks": {"Stop": [{"hooks": [{"type": "command", "command": "plugin.sh"}]}]}},
        )
        assert _run(m) == 0
        out = capsys.readouterr().out
        assert "my-push-guard.sh" in out and "plugin.sh" in out and "the status line" in out
        assert not _commands(out)
        assert _run(m, "--hooks-reviewed") == 0
        assert _commands(capsys.readouterr().out)

    def test_after_installing_it_everything_passes(self, m, fakes, capsys):
        _install_all_but_settings(m)
        _run(m)
        _put(m.drop_in, (m.work / "setup" / m.drop_in.name).read_bytes())
        _mkdir(m.claude)
        capsys.readouterr()
        assert _run(m, "--check") == 0
        assert _run(m) == 0
        out = capsys.readouterr().out
        assert "The guard is on" in out and not _commands(out)
        assert fakes == []

    def test_existing_managed_settings_are_left_alone(self, m, capsys):
        _install_all_but_settings(m)
        main = _put(m.claude / "managed-settings.json", {"env": {"A": "1"}, "model": "x"})
        before = main.read_bytes()
        _run(m)
        assert main.read_bytes() == before
        assert str(main) not in [c[-1] for c in _commands(capsys.readouterr().out)]


class TestExistingInstall:
    def test_keeps_the_installed_policy(self, m, capsys):
        _install_policy(m)
        assert _run(m) == 0
        assert str(m.policy) not in capsys.readouterr().out

    def test_stops_on_a_policy_the_guard_ignores(self, m, fakes, capsys):
        _mkdir(m.base)
        _put(m.policy, {"version": 2})
        assert _run(m) == 1
        assert "version must be 1" in capsys.readouterr().err
        assert fakes == []

    def test_an_edited_draft_survives_the_next_run(self, m, capsys):
        _run(m)
        draft = m.work / "setup" / "policy.json"
        draft.write_text(json.dumps({**setup_cli.POLICY, "human_timeout_seconds": 60}))
        _run(m)
        assert json.loads(draft.read_text())["human_timeout_seconds"] == 60

    def test_an_invalid_draft_is_refused(self, m, capsys):
        _run(m)
        (m.work / "setup" / "policy.json").write_text('{"version": 1, "approval_mode": "yolo"}')
        capsys.readouterr()
        assert _run(m) == 1
        captured = capsys.readouterr()
        assert "approval_mode" in captured.err and not _commands(captured.out)

    def test_ref_moves_a_working_install(self, m, fakes, capsys):
        _install_runtime(m, OTHER)
        _install_helpers(m)
        _install_policy(m)
        _put(m.drop_in, _file(m, STANZA))
        _mkdir(m.claude)
        assert _run(m) == 0
        assert fakes == []
        capsys.readouterr()
        assert _run(m, "--ref", "9.9.9") == 0
        assert fakes == [COMMIT]
        assert [c[-1] for c in _commands(capsys.readouterr().out)] == [str(m.staged)]

    def test_changed_helpers_are_reinstalled(self, m, capsys):
        _install_all_but_settings(m)
        _put(m.launcher, "#!/bin/dash\nexit 0\n")
        assert _run(m) == 0
        assert f"{m.libexec}/" in [c[-1] for c in _commands(capsys.readouterr().out)]


class TestSettings:
    def _settings(self, m, **changes):
        data = json.loads(_file(m, STANZA))
        data.update(changes)
        return data

    def _install(self, m, data, path=None):
        _mkdir(m.claude)
        return _put(path or m.claude / "managed-settings.json", data)

    def test_main_file_counts(self, m):
        self._install(m, self._settings(m))
        assert setup_cli.check_settings(m).ok

    def test_broken_json_stops_setup(self, m, fakes, capsys):
        self._install(m, "{oops")
        assert _run(m) == 1
        assert "can't be read as JSON" in capsys.readouterr().err
        assert fakes == []
        assert _run(m, "--check") == 1

    def test_a_later_drop_in_can_switch_managed_only_off(self, m):
        self._install(m, self._settings(m))
        self._install(m, {"allowManagedHooksOnly": False}, m.drop_in.parent / "90-x.json")
        assert "allowManagedHooksOnly is off" in setup_cli.check_settings(m).detail

    def test_needs_on_failure_block(self, m):
        data = self._settings(m)
        del data["hooks"]["PreToolUse"][0]["hooks"][0]["onFailure"]
        self._install(m, data)
        assert "onFailure" in setup_cli.check_settings(m).detail

    def test_a_narrow_matcher_is_not_the_guard(self, m):
        data = self._settings(m)
        data["hooks"]["PreToolUse"][0]["matcher"] = "Bash"
        self._install(m, data)
        assert not setup_cli.check_settings(m).ok

    def test_group_writable_settings_are_a_problem(self, m):
        self._install(m, self._settings(m)).chmod(0o664)
        assert "writable" in setup_cli.check_settings(m).detail

    def test_the_old_home_runtime_entry_is_not_doubled(self, m, capsys):
        _install_all_but_settings(m)
        old = "$HOME/Library/Application Support/phlegyas/runtime/current/bin/python"
        hook = {"type": "command", "command": f'"{old}" -I -m phlegyas.guard'}
        self._install(m, {"hooks": {"PreToolUse": [{"matcher": "*", "hooks": [hook]}]}})
        assert _run(m, "--hooks-reviewed") == 1
        captured = capsys.readouterr()
        assert "Moving an existing install" in captured.err and not _commands(captured.out)

    def test_a_device_management_profile_is_reported(self, m):
        self._install(m, self._settings(m))
        _put(m.managed_prefs / "me" / "com.anthropic.claudecode.plist", b"x")
        assert "ignore managed settings files" in setup_cli.check_settings(m).detail

    @pytest.mark.parametrize("hooks", [[], "x", {"PreToolUse": "x"}, {"PreToolUse": [1, {}]}])
    def test_odd_shapes_do_not_crash(self, m, hooks):
        self._install(m, {"hooks": hooks})
        assert setup_cli.check_settings(m).detail == "not installed"


class TestRuntime:
    def test_must_point_at_a_release(self, m):
        _install_runtime(m)
        m.runtime.unlink()
        m.runtime.symlink_to(m.home)
        assert "doesn't point at a release" in setup_cli.check_runtime(m).detail

    def test_a_writable_release_is_a_problem(self, m):
        _install_runtime(m)
        m.runtime.resolve().chmod(0o775)
        assert "writable" in setup_cli.check_runtime(m).detail

    def test_wrong_owner_is_a_problem(self, m, tmp_path):
        _install_runtime(m)
        other = Machine(home=m.home, base=m.base, owner_uid=os.getuid() + 1)
        assert "owner" in setup_cli.check_runtime(other).detail


class TestCommandLine:
    def test_not_on_linux(self, m, monkeypatch, capsys):
        monkeypatch.setattr(setup_cli.sys, "platform", "linux")
        assert _run(m) == 1
        assert "only on macOS" in capsys.readouterr().err

    def test_refuses_root(self, m, monkeypatch, capsys):
        monkeypatch.setattr(setup_cli.os, "geteuid", lambda: 0)
        assert _run(m) == 1
        assert "without sudo" in capsys.readouterr().err

    def test_commands_survive_spaces(self, tmp_path):
        spaced = Machine(home=tmp_path / "a b")
        assert shlex.split(setup_cli.runtime_command(spaced))[-1] == str(spaced.staged)

    def test_backups_are_never_loaded_as_drop_ins(self, m):
        _put(m.drop_in, "{}")
        (command,) = setup_cli._backup(m.drop_in)
        assert re.search(r"\.json\.bak-\d{8}-\d{6}$", shlex.split(command)[-1])


def test_the_written_policy_is_the_default_policy(tmp_path):
    path = _put(tmp_path / "p" / "policy.json", setup_cli.POLICY)
    loaded = load_policy(path, required_uid=os.getuid())
    assert loaded == DEFAULT_POLICY.replace(protected=True)


class TestSource:
    """fetch_source against a local repository (the real function, saved before the fakes)."""

    @pytest.fixture
    def origin(self, tmp_path):
        repo = tmp_path / "origin"
        env = {**os.environ, "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_SYSTEM": "/dev/null"}

        def git(*args):
            base = ["git", "-c", "user.name=t", "-c", "user.email=t@t", "-C", str(repo)]
            subprocess.run([*base, *args], check=True, capture_output=True, env=env)

        repo.mkdir()
        git("init", "-q", "-b", "main")
        for tag in ("0.9.1", "0.10.0", "0.2.0", "nightly"):
            (repo / "f").write_text(tag)
            git("add", "f")
            git("commit", "-q", "--no-gpg-sign", "-m", tag)
            git("tag", "--no-sign", tag)
        return repo

    def test_picks_the_highest_release(self, m, origin):
        repo, ref, commit = _FETCH(m, None, str(origin))
        assert ref == "0.10.0"
        assert _FILES_AT(repo, commit, ["f"]) == {"f": b"0.10.0"}

    def test_reads_the_commit_not_the_folder(self, m, origin):
        repo, _, commit = _FETCH(m, "main", str(origin))
        (repo / "f").write_text("tampered")
        assert _FILES_AT(repo, commit, ["f"]) == {"f": b"nightly"}

    @pytest.mark.parametrize("ref", ["nope", "--upload-pack=x"])
    def test_unknown_ref(self, m, origin, ref):
        with pytest.raises(SetupError, match="not a release"):
            _FETCH(m, ref, str(origin))


_FETCH = setup_cli.fetch_source
_FILES_AT = setup_cli.files_at
