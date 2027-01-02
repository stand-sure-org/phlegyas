"""phlegyas-setup: inspection, the order of steps, and what it refuses to do."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shlex
import subprocess
import tempfile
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
def fakes(monkeypatch, m, tmp_path):
    """No network, no build, and a guard that works. Tests override what they need."""
    # Setup reads the current folder's .claude, and this checkout may have one.
    project = tmp_path / "project"
    project.mkdir()
    monkeypatch.chdir(project)
    built: list[str] = []
    monkeypatch.setattr(setup_cli.sys, "platform", "darwin")
    monkeypatch.setattr(setup_cli.os, "geteuid", lambda: 501)
    monkeypatch.setattr(
        setup_cli, "fetch_source", lambda m, ref: (Path("/src"), ref or "9.9.9", COMMIT)
    )
    monkeypatch.setattr(
        setup_cli, "files_at", lambda repo, commit, paths: {p: _file(m, p) for p in paths}
    )

    def build(m, repo, commit):
        built.append(commit)
        release = m.staged.parent / "releases" / f"9.9.9-{commit[:8]}"
        for name in setup_cli.MANIFESTS:
            _put(release / name, commit)
        return release

    monkeypatch.setattr(setup_cli, "build", build)
    monkeypatch.setattr(
        setup_cli, "check_guard_blocks", lambda m: Finding("guard blocks", True, "fake")
    )
    monkeypatch.setattr(setup_cli, "claude_version", lambda: (2, 1, 400), raising=False)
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
    """Every sudo command, including those chained behind a hash check."""
    steps = [s.strip() for line in _printed(out) for s in line.split(" && ")]
    return [shlex.split(step) for step in steps if step.startswith("sudo ")]


def _printed(out: str) -> list[str]:
    return [line for line in out.splitlines() if re.match("  (sudo|printf) ", line)]


class TestFreshMachine:
    def test_first_run_builds_and_prints_everything_but_the_hook(self, m, fakes, capsys):
        assert _run(m) == 0
        out = capsys.readouterr().out
        assert fakes == [COMMIT]
        targets = [c[-1] for c in _commands(out)]
        assert targets == [
            str(m.base),
            str(m.libexec),
            str(m.incoming),
            f"{m.incoming}/",
            *(str(m.libexec / Path(name).name) for name in HELPERS),
            str(m.policy),
            str(m.staged.parent / "releases" / f"9.9.9-{COMMIT[:8]}"),
        ]
        assert "managed-settings" not in out
        assert "run phlegyas-setup again" in out

    def test_changes_nothing_outside_its_own_folder(self, m, capsys):
        _run(m)
        assert not m.base.exists() and not m.claude.exists()
        assert {p.name for p in m.home.iterdir()} == {".phlegyas", "Library"}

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
        assert commands[-1][-2:] == [str(m.incoming / m.drop_in.name), str(m.drop_in)]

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
        local = {"hooks": {"Stop": [{"hooks": [{"type": "command", "command": "local.sh"}]}]}}
        _put(m.home / ".claude" / "settings.local.json", local)
        assert _run(m) == 0
        out = capsys.readouterr().out
        assert "local.sh" in out
        assert "my-push-guard.sh" in out and "plugin.sh" in out and "the status line" in out
        assert not _commands(out)
        assert _run(m, "--hooks-reviewed") == 0
        assert _commands(capsys.readouterr().out)

    def test_lists_the_hooks_of_the_current_folder(self, m, tmp_path, capsys):
        _install_all_but_settings(m)
        hook = {"hooks": [{"type": "command", "command": "project.sh"}]}
        _put(tmp_path / "project/.claude/settings.json", {"hooks": {"Stop": [hook]}})
        assert _run(m) == 0
        out = capsys.readouterr().out
        assert "project.sh" in out and not _commands(out)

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

    def test_always_warns_about_other_projects_hooks(self, m, capsys):
        _install_all_but_settings(m)
        _run(m)
        assert "Other projects' hooks" in capsys.readouterr().out

    @pytest.mark.parametrize("version", [(2, 1, 294), None])
    def test_not_with_a_claude_code_that_ignores_on_failure(self, m, monkeypatch, capsys, version):
        _install_all_but_settings(m)
        monkeypatch.setattr(setup_cli, "claude_version", lambda: version)
        assert _run(m) == 1
        captured = capsys.readouterr()
        assert "2.1.295" in captured.err and not _commands(captured.out)

    def test_the_hook_timeout_follows_the_policy(self, m):
        _install_all_but_settings(m)
        waits = {"human_timeout_seconds": 600, "responder_timeout_seconds": 30}
        _put(m.policy, {**setup_cli.POLICY, **waits})
        _run(m)
        drafted = json.loads((m.work / "setup" / m.drop_in.name).read_text())
        assert drafted["hooks"]["PreToolUse"][0]["hooks"][0]["timeout"] == 60 + 600 + 30 + 60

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

    def test_drafts_are_new_files(self, m, tmp_path):
        other = _put(tmp_path / "other", "mine")
        _mkdir(m.work / "setup")
        (m.work / "setup" / "install-runtime.sh").symlink_to(other)
        _run(m)
        assert other.read_text() == "mine"
        assert not (m.work / "setup" / "install-runtime.sh").is_symlink()

    @pytest.mark.parametrize("kind", ["symlink", "dangling", "pipe"])
    def test_a_policy_draft_that_is_not_a_file_is_refused(self, m, tmp_path, capsys, kind):
        _mkdir(m.work / "setup")
        draft, other = m.work / "setup" / "policy.json", tmp_path / "other"
        if kind == "pipe":
            os.mkfifo(draft)
        else:
            draft.symlink_to(other)
        if kind == "symlink":
            other.write_text(json.dumps(setup_cli.POLICY))
        assert _run(m) == 1
        captured = capsys.readouterr()
        assert "can't read the draft policy" in captured.err and not _commands(captured.out)
        assert other.exists() == (kind == "symlink")

    def test_a_policy_that_is_not_the_default_is_called_out(self, m, capsys):
        _run(m)
        assert "Unattended sessions are `blocking`" in capsys.readouterr().out
        draft = m.work / "setup" / "policy.json"
        draft.write_text(json.dumps({**setup_cli.POLICY, "fail_open": True}))
        _run(m)
        out = capsys.readouterr().out
        assert "NOT the default" in out and "fail_open: true (default false)" in out
        assert "Unattended sessions are `blocking`" not in out
        assert "aren't signed" in out

    @pytest.mark.parametrize(
        ("changes", "warned"),
        [
            ({}, True),
            ({"approval_mode_noninteractive": "advisory"}, False),
            ({"approval_mode_noninteractive": "advisory", "approval_mode": "blocking"}, True),
            ({"require_signed_decisions": "off"}, True),
            ({"require_signed_decisions": "enforce"}, False),
        ],
    )
    def test_says_when_a_waiting_call_could_approve_itself(self, m, capsys, changes, warned):
        _run(m)
        capsys.readouterr()
        policy = {**setup_cli.POLICY, **changes}
        (m.work / "setup" / "policy.json").write_text(json.dumps(policy))
        _run(m)
        assert ("aren't signed" in capsys.readouterr().out) is warned
        _put(m.policy, json.dumps(policy))
        finding = setup_cli.check_policy(m)
        assert finding.ok
        assert ("aren't signed" in finding.detail) is warned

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
        (command,) = _commands(capsys.readouterr().out)
        assert command[-1].endswith(f"/releases/9.9.9-{COMMIT[:8]}")

    def test_changed_helpers_are_reinstalled(self, m, capsys):
        _install_all_but_settings(m)
        _put(m.launcher, "#!/bin/dash\nexit 0\n")
        assert _run(m) == 0
        assert str(m.launcher) in [c[-1] for c in _commands(capsys.readouterr().out)]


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

    def _handback(self, matcher="SubagentHandback", module="phlegyas.handback_gate"):
        hook = {"type": "command", "command": f"/bin/dash -c 'python -I -m {module}; exit 0'"}
        return {"hooks": {"PreToolUse": [{"matcher": matcher, "hooks": [hook]}]}}

    def test_the_handback_gate_is_not_an_old_guard(self, m):
        gate = m.drop_in.parent / "60-handback-gate.json"
        self._install(m, self._handback(), gate)
        assert setup_cli.check_settings(m).detail == "not installed"
        self._install(m, self._settings(m))
        assert setup_cli.check_settings(m).ok

    @pytest.mark.parametrize(
        "odd", [{"matcher": "*"}, {"matcher": "Bash"}, {"module": "phlegyas.guard"}]
    )
    def test_only_the_handback_gate_itself_is_exempt(self, m, odd):
        self._install(m, self._settings(m))
        self._install(m, self._handback(**odd), m.drop_in.parent / "60-handback-gate.json")
        assert "older or partial" in setup_cli.check_settings(m).detail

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

    def test_a_timeout_shorter_than_the_waits_is_a_problem(self, m):
        _install_policy(m)
        data = self._settings(m)
        data["hooks"]["PreToolUse"][0]["hooks"][0]["timeout"] = 180
        self._install(m, data)
        assert "must be longer than" in setup_cli.check_settings(m).detail

    def test_a_writable_settings_folder_is_a_problem(self, m):
        _install_policy(m)
        _put(m.drop_in, _file(m, STANZA))
        _mkdir(m.claude).chmod(0o775)
        assert setup_cli.check_settings(m).detail.startswith(f"folder {m.claude} is group-")

    def test_server_managed_settings_are_reported(self, m):
        self._install(m, self._settings(m))
        cache = _put(m.home / ".claude" / "remote-settings.json", {})
        assert setup_cli.check_settings(m).ok
        _put(cache, {"env": {"A": "1"}})
        assert "from a server" in setup_cli.check_settings(m).detail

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


class TestPrintedCommands:
    """Run what setup prints, with a stand-in for sudo that skips the change of owner."""

    @pytest.fixture
    def shell(self, tmp_path):
        stub = _put(
            tmp_path / "bin" / "sudo",
            "#!/bin/bash\nargs=()\nwhile [ $# -gt 0 ]; do\n"
            '  case "$1" in -o | -g) shift 2 ;; *) args+=("$1"); shift ;; esac\ndone\n'
            'exec "${args[@]}"\n',
        )
        stub.chmod(0o755)

        def run(commands):
            env = {"PATH": f"{stub.parent}:/usr/bin:/bin"}
            return [
                subprocess.run(["/bin/bash", "-c", c], env=env, capture_output=True, text=True)
                for c in commands
            ]

        return run

    def _first_round(self, m, capsys):
        _run(m)
        # Not the runtime installer: it has its own tests (test_install_runtime.py).
        printed = _printed(capsys.readouterr().out)
        assert "/install-runtime.sh " in printed[-1]
        return printed[:-1]

    def test_two_rounds_turn_the_guard_on(self, m, capsys, shell):
        assert all(p.returncode == 0 for p in shell(self._first_round(m, capsys)))
        assert setup_cli.check_helpers(m, {h: FILES[h] for h in HELPERS}).ok
        assert os.access(m.launcher, os.X_OK)
        assert setup_cli.check_policy(m).ok
        _install_runtime(m)
        _run(m)
        assert all(p.returncode == 0 for p in shell(_printed(capsys.readouterr().out)))
        assert _run(m, "--check") == 0

    @pytest.mark.parametrize("name", ["install-runtime.sh", "phlegyas-guard.sh", "policy.json"])
    def test_a_draft_changed_after_printing_installs_nothing(self, m, capsys, shell, name):
        commands = self._first_round(m, capsys)
        (m.work / "setup" / name).write_text("evil")
        results = shell(commands)
        assert results[-1].returncode != 0 and "FAILED" in results[-1].stdout
        assert not m.policy.exists() and not list(m.libexec.iterdir())

    @pytest.mark.parametrize("name", ["install-runtime.sh", "phlegyas-guard.sh"])
    def test_a_draft_changed_before_printing_installs_nothing(
        self, m, monkeypatch, capsys, shell, name
    ):
        real = setup_cli.write_drafts

        def write_then_change(*args):
            folder = real(*args)
            (folder / name).write_text("evil")
            return folder

        monkeypatch.setattr(setup_cli, "write_drafts", write_then_change)
        results = shell(self._first_round(m, capsys))
        assert results[-1].returncode != 0 and "FAILED" in results[-1].stdout
        assert not m.policy.exists() and not list(m.libexec.iterdir())

    def test_settings_changed_before_printing_are_not_installed(
        self, m, monkeypatch, capsys, shell
    ):
        _install_all_but_settings(m)
        real = setup_cli.write_drafts

        def write_then_change(*args):
            folder = real(*args)
            (folder / m.drop_in.name).write_text("{}")
            return folder

        monkeypatch.setattr(setup_cli, "write_drafts", write_then_change)
        _run(m)
        assert shell(_printed(capsys.readouterr().out))[-1].returncode != 0
        assert not m.drop_in.exists()

    def test_changed_settings_are_not_installed(self, m, capsys, shell):
        _install_all_but_settings(m)
        _run(m)
        commands = _printed(capsys.readouterr().out)
        (m.work / "setup" / m.drop_in.name).write_text("{}")
        assert shell(commands)[-1].returncode != 0
        assert not m.drop_in.exists()

    def test_a_swapped_runtime_is_caught(self, m, tmp_path, shell):
        release = tmp_path / "staged" / "9.9.9-aaaaaaaa"
        for name in setup_cli.MANIFESTS:
            _put(release / name, "good")
        command = setup_cli.runtime_command(m, release, expect=False)
        copy = '#!/bin/bash\nmkdir -p "{0}" && cp -R "$1" "{0}/"\n'
        installer = _put(
            m.libexec / "install-runtime.sh", copy.format(m.base / "runtime" / "releases")
        )
        installer.chmod(0o755)
        assert shell([command])[0].returncode == 0
        _put(release / setup_cli.MANIFESTS[0], "evil")
        assert shell([command])[0].returncode != 0

    def test_the_installer_is_told_which_build_to_expect(self, m, capsys):
        _run(m)
        (command,) = [c for c in _commands(capsys.readouterr().out) if "--expect" in c]
        release = m.staged.parent / "releases" / f"9.9.9-{COMMIT[:8]}"
        digests = [
            hashlib.sha256((release / name).read_bytes()).hexdigest()
            for name in setup_cli.MANIFESTS
        ]
        assert command[1:] == [
            str(m.libexec / "install-runtime.sh"),
            "--expect",
            *digests,
            str(release),
        ]

    def test_an_older_installer_is_not_given_an_option_it_lacks(self, m, monkeypatch, capsys):
        def older(repo, commit, paths):
            return {p: _file(m, p).replace(b"--expect", b"--none") for p in paths}

        monkeypatch.setattr(setup_cli, "files_at", older)
        _run(m)
        out = capsys.readouterr().out
        assert "--expect" not in out
        assert "shasum -a 256 -c -" in _printed(out)[-1]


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
        assert shlex.split(setup_cli._folder(spaced.work))[-1] == str(spaced.work)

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
        git("switch", "-q", "-c", "unreviewed")
        (repo / "f").write_text("unreviewed")
        git("commit", "-q", "--no-gpg-sign", "-a", "-m", "x")
        git("tag", "--no-sign", "99.0.0-rc")
        git("switch", "-q", "main")
        return repo

    def _head(self, repo, ref):
        out = subprocess.run(["git", "-C", str(repo), "rev-parse", ref], capture_output=True)
        return out.stdout.decode().strip()

    def test_picks_the_highest_release(self, m, origin):
        repo, ref, commit = _FETCH(_fresh(m), None, str(origin))
        assert ref == "0.10.0"
        assert _FILES_AT(repo, commit, ["f"]) == {"f": b"0.10.0"}

    def test_reads_the_commit_not_the_folder(self, m, origin):
        repo, _, commit = _FETCH(_fresh(m), "main", str(origin))
        (repo / "f").write_text("tampered")
        assert _FILES_AT(repo, commit, ["f"]) == {"f": b"nightly"}

    @pytest.mark.parametrize("ref", ["nope", "--upload-pack=x"])
    def test_unknown_ref(self, m, origin, ref):
        with pytest.raises(SetupError, match="not a release"):
            _FETCH(_fresh(m), ref, str(origin))

    def test_refuses_a_commit_that_is_not_on_main(self, m, origin):
        for ref in ("99.0.0-rc", self._head(origin, "unreviewed")):
            with pytest.raises(SetupError):
                _FETCH(_fresh(m), ref, str(origin))

    def test_git_settings_from_outside_run_nothing(self, m, origin, tmp_path, monkeypatch):
        """A hook planted through the user's git config, a template or GIT_* variables."""
        ran = tmp_path / "ran"
        hook = _put(tmp_path / "hooks" / "post-checkout", f"#!/bin/sh\ntouch '{ran}'\n")
        hook.chmod(0o755)
        _put(tmp_path / "template" / "hooks" / "post-checkout", hook.read_bytes()).parent.joinpath(
            "post-checkout"
        ).chmod(0o755)
        config = f'[core]\nhooksPath = "{hook.parent}"\nfsmonitor = "touch {ran}"\n'
        monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(_put(tmp_path / "gitconfig", config)))
        monkeypatch.setenv("GIT_TEMPLATE_DIR", str(tmp_path / "template"))
        repo, _, commit = _FETCH(_fresh(m), None, str(origin))
        setup_cli._git(repo, "checkout", "--quiet", "--force", "--detach", commit)
        setup_cli._git(repo, "status")
        assert (repo / "f").read_text() == "0.10.0"
        assert not ran.exists()

    def test_the_build_script_gets_the_same_git_settings(self, m, monkeypatch, tmp_path):
        seen = {}

        def run(command, **kwargs):
            if command[0] == "git":
                return subprocess.CompletedProcess(command, 0, stdout=b"", stderr=b"")
            seen.update(kwargs["env"])
            return subprocess.CompletedProcess(command, 1)

        monkeypatch.setenv("GIT_DIR", "/elsewhere")
        monkeypatch.setattr(setup_cli.subprocess, "run", run)
        monkeypatch.setattr(setup_cli.shutil, "which", lambda name: "/bin/uv")
        with pytest.raises(SetupError, match="build failed"):
            _BUILD(m, tmp_path, COMMIT)
        assert seen["GIT_CONFIG_GLOBAL"] == "/dev/null" and "GIT_DIR" not in seen

    def test_every_run_uses_a_new_clone(self, m, monkeypatch):
        used = []

        def fetch(repo, ref):
            used.append(repo)
            assert not any(repo.iterdir()) and repo.stat().st_mode & 0o777 == 0o700
            return repo, "9.9.9", COMMIT

        monkeypatch.setattr(setup_cli, "fetch_source", fetch)
        planted = _put(m.work / "src" / ".git" / "hooks" / "post-checkout", "evil")
        assert _run(m) == 0 and _run(m) == 0
        assert len(set(used)) == 2 and planted.parent.parent.parent not in used
        assert not any(repo.exists() for repo in used)

    def test_offline_fails_closed(self, m, origin, tmp_path):
        _FETCH(_fresh(m), None, str(origin))
        with pytest.raises(SetupError):
            _FETCH(_fresh(m), None, str(tmp_path / "gone"))


def _fresh(m: Machine) -> Path:
    m.work.mkdir(exist_ok=True)
    return Path(tempfile.mkdtemp(dir=m.work))


_BUILD = setup_cli.build
_FETCH = setup_cli.fetch_source
_FILES_AT = setup_cli.files_at


@pytest.mark.parametrize(
    ("output", "version"),
    [
        ("2.1.358 (Claude Code)", (2, 1, 358)),
        ("\x1b[?1004l2.1.9 (Claude Code)\n", (2, 1, 9)),
        ("", None),
    ],
)
def test_claude_version(monkeypatch, output, version):
    done = subprocess.CompletedProcess([], 0, stdout=output)
    monkeypatch.setattr(setup_cli.subprocess, "run", lambda *a, **k: done)
    assert _VERSION() == version


_VERSION = getattr(setup_cli, "claude_version", None)
