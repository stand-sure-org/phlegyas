"""S4: fail-closed launcher, managed settings stanza, runtime release (DESIGN §4)."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from phlegyas.policy import DEFAULT_POLICY

REPO_ROOT = Path(__file__).resolve().parent.parent
LAUNCHER = REPO_ROOT / "deploy" / "phlegyas-guard.sh"
MANAGED = REPO_ROOT / "deploy" / "managed-settings.example.json"
RELEASE = REPO_ROOT / "scripts" / "release-runtime.sh"
RUNTIME_REL = Path("Library/Application Support/phlegyas/runtime")

DANGEROUS = json.dumps({"tool_name": "Bash", "tool_input": {"command": "rm -rf /"}})
SAFE = json.dumps({"tool_name": "Bash", "tool_input": {"command": "git status"}})


def _env(home: Path) -> dict[str, str]:
    return {"HOME": str(home), "PATH": "/usr/bin:/bin", "PHLEGYAS_NOTIFY_MACOS": "false"}


def _runtime_python(home: Path) -> Path:
    return home / RUNTIME_REL / "current" / "bin" / "python"


def _install_fake_runtime(home: Path) -> Path:
    """`current/bin/python` is a wrapper that execs this venv's python.

    A plain symlink to the venv python would lose the venv (and its packages).
    """
    py = _runtime_python(home)
    py.parent.mkdir(parents=True)
    py.write_text(f'#!/bin/sh\nexec "{sys.executable}" "$@"\n')
    py.chmod(0o755)
    return py


def _launch(cmd: list[str], home: Path, stdin: str = SAFE) -> subprocess.CompletedProcess:
    return subprocess.run(
        cmd, input=stdin, capture_output=True, text=True, env=_env(home), cwd=home, timeout=60
    )


def _managed_hook() -> dict:
    data = json.loads(MANAGED.read_text())
    (entry,) = data["hooks"]["PreToolUse"]
    (hook,) = entry["hooks"]
    return {"settings": data, "entry": entry, "hook": hook}


def _launchers() -> list[tuple[str, list[str]]]:
    return [
        ("file", ["/bin/sh", str(LAUNCHER)]),
        ("managed", ["/bin/sh", "-c", _managed_hook()["hook"]["command"]]),
    ]


LAUNCHER_IDS = ["file", "managed"]


# ---------------------------------------------------------------------------
# Launcher: both the .sh file and the command inlined in managed settings
# ---------------------------------------------------------------------------


@pytest.mark.integration
@pytest.mark.parametrize("which", LAUNCHER_IDS)
class TestLauncher:
    def _cmd(self, which: str) -> list[str]:
        return dict(_launchers())[which]

    def test_missing_runtime_exits_2(self, which, tmp_path):
        proc = _launch(self._cmd(which), tmp_path)
        assert proc.returncode == 2
        assert "guard runtime missing; failing closed" in proc.stderr

    def test_dangling_runtime_symlink_exits_2(self, which, tmp_path):
        py = _runtime_python(tmp_path)
        py.parent.mkdir(parents=True)
        py.symlink_to(tmp_path / "gone" / "python3")
        assert _launch(self._cmd(which), tmp_path).returncode == 2

    def test_non_executable_runtime_exits_2(self, which, tmp_path):
        py = _runtime_python(tmp_path)
        py.parent.mkdir(parents=True)
        py.write_text("#!/bin/sh\nexit 0\n")
        py.chmod(0o644)
        assert _launch(self._cmd(which), tmp_path).returncode == 2

    def test_present_runtime_blocks_dangerous(self, which, tmp_path):
        _install_fake_runtime(tmp_path)
        proc = _launch(self._cmd(which), tmp_path, DANGEROUS)
        assert proc.returncode == 2, proc.stderr
        assert "Blocked by phlegyas" in proc.stderr

    def test_present_runtime_passes_safe(self, which, tmp_path):
        _install_fake_runtime(tmp_path)
        proc = _launch(self._cmd(which), tmp_path, SAFE)
        assert proc.returncode == 0, proc.stderr

    def test_runs_isolated_module(self, which, tmp_path):
        py = _runtime_python(tmp_path)
        py.parent.mkdir(parents=True)
        py.write_text('#!/bin/sh\nprintf "%s\\n" "$@"\n')
        py.chmod(0o755)
        proc = _launch(self._cmd(which), tmp_path)
        assert proc.stdout.split() == ["-I", "-m", "phlegyas.guard"]


def test_launcher_uses_only_sealed_system_shell():
    first = LAUNCHER.read_text().splitlines()[0]
    assert first == "#!/bin/sh"
    assert _managed_hook()["hook"]["command"].startswith("/bin/sh -c ")


# ---------------------------------------------------------------------------
# Managed settings stanza (DESIGN §4.3, §11)
# ---------------------------------------------------------------------------


class TestManagedSettings:
    def test_is_valid_json(self):
        json.loads(MANAGED.read_text())

    def test_allow_managed_hooks_only(self):
        assert _managed_hook()["settings"]["allowManagedHooksOnly"] is True

    def test_matches_every_tool(self):
        assert _managed_hook()["entry"]["matcher"] == "*"

    def test_failure_blocks(self):
        assert _managed_hook()["hook"]["onFailure"] == "block"

    def test_command_hook(self):
        assert _managed_hook()["hook"]["type"] == "command"

    def test_timeout_in_seconds_covers_both_phases(self):
        expected = (
            DEFAULT_POLICY.human_timeout_seconds + DEFAULT_POLICY.supervisor_timeout_seconds + 60
        )
        assert _managed_hook()["hook"]["timeout"] == expected

    def test_only_pre_tool_use_hook(self):
        assert list(_managed_hook()["settings"]["hooks"]) == ["PreToolUse"]


# ---------------------------------------------------------------------------
# release-runtime.sh: argument handling (fast) and a full build (opt-in)
# ---------------------------------------------------------------------------


def _release(args: list[str], home: Path, **extra: str) -> subprocess.CompletedProcess:
    env = _env(home)
    env["PATH"] = os.environ.get("PATH", env["PATH"])
    env.update(extra)
    return subprocess.run(
        ["/bin/bash", str(RELEASE), *args],
        capture_output=True,
        text=True,
        env=env,
        cwd=REPO_ROOT,
        timeout=900,
    )


class TestReleaseScriptArgs:
    def test_requires_ref(self, tmp_path):
        proc = _release([], tmp_path)
        assert proc.returncode != 0
        assert "usage" in proc.stderr.lower()

    def test_rejects_unknown_ref(self, tmp_path):
        proc = _release(["no-such-ref-xyz"], tmp_path)
        assert proc.returncode != 0
        assert not (tmp_path / RUNTIME_REL).exists()

    def test_refuses_editable_or_working_tree(self):
        text = RELEASE.read_text()
        assert "git archive" in text
        assert "pip install -e" not in text
        assert "--editable" not in text


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false", *args],
        capture_output=True,
        text=True,
        cwd=repo,
        check=True,
    ).stdout.strip()


@pytest.fixture
def scratch_repo(tmp_path) -> Path:
    """The working tree, committed twice into a throwaway repo (no hooks, no remote)."""
    repo = tmp_path / "repo"
    shutil.copytree(
        REPO_ROOT,
        repo,
        ignore=shutil.ignore_patterns(
            ".git", ".venv", "__pycache__", ".pytest_cache", "*.egg-info"
        ),
    )
    _git(repo, "init", "-q")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "--no-verify", "-m", "one")
    _git(repo, "commit", "-q", "--no-verify", "--allow-empty", "-m", "two")
    return repo


def _release_in(repo: Path, ref: str, home: Path) -> subprocess.CompletedProcess:
    env = _env(home)
    env["PATH"] = os.environ.get("PATH", env["PATH"])
    return subprocess.run(
        ["/bin/bash", str(repo / "scripts" / "release-runtime.sh"), ref],
        capture_output=True,
        text=True,
        env=env,
        cwd=repo,
        timeout=900,
    )


@pytest.mark.integration
@pytest.mark.skipif(
    os.environ.get("PHLEGYAS_RELEASE_TEST") != "1",
    reason="builds full venvs from PyPI; set PHLEGYAS_RELEASE_TEST=1",
)
class TestReleaseBuild:
    def test_release_switch_rollback_and_launch(self, tmp_path, scratch_repo):
        home = tmp_path / "home"
        home.mkdir()
        first = _release_in(scratch_repo, "HEAD~1", home)
        assert first.returncode == 0, first.stderr
        second = _release_in(scratch_repo, "HEAD", home)
        assert second.returncode == 0, second.stderr

        runtime = home / RUNTIME_REL
        current = runtime / "current"
        assert current.is_symlink()
        assert len(list((runtime / "releases").iterdir())) == 2
        head = _git(scratch_repo, "rev-parse", "--short=8", "HEAD")
        assert os.readlink(current).endswith(head)
        # No stray link inside any release (BSD `mv` onto a dir symlink), no temp link left.
        for rel in (runtime / "releases").iterdir():
            assert not any(p.name.startswith("current") for p in rel.iterdir())
        assert not list(runtime.glob("current.tmp*"))

        # The installed package is the wheel inside the release, not a checkout.
        where = subprocess.run(
            [
                str(current / "bin" / "python"),
                "-I",
                "-c",
                "import phlegyas; print(phlegyas.__file__)",
            ],
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        assert str(runtime) in where or str(runtime.resolve()) in where
        assert str(scratch_repo) not in where

        for _which, cmd in _launchers():
            assert _launch(cmd, home, DANGEROUS).returncode == 2
            assert _launch(cmd, home, SAFE).returncode == 0

        # Re-releasing an existing build only re-tests and re-points (rollback path).
        back = _release_in(scratch_repo, "HEAD~1", home)
        assert back.returncode == 0, back.stderr
        assert "already built" in back.stdout
        assert os.readlink(current).endswith(_git(scratch_repo, "rev-parse", "--short=8", "HEAD~1"))
