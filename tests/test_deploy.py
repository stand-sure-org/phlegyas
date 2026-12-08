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


class TestReleaseUsesStandalonePython:
    """Each release carries its own pinned CPython, not a venv on a shared interpreter."""

    text = RELEASE.read_text()

    def test_pins_a_standalone_cpython(self):
        import re

        assert re.search(r'^PY_VERSION="3\.13\.\d+"$', self.text, re.M)
        assert "uv python install" in self.text
        assert "--no-bin" in self.text

    def test_no_venv_and_no_base_python_override(self):
        assert "-m venv" not in self.text
        assert "PHLEGYAS_BASE_PYTHON" not in self.text

    def test_entry_point_is_unchanged(self):
        assert "../python/bin/python3" in self.text

    def test_trust_cli_is_in_bin_and_relocatable(self):
        # The skills run "$R/phlegyas-trust" with R=<runtime>/current/bin. pip's
        # console script has an absolute shebang, so the release ships a wrapper
        # that finds python next to itself.
        assert "bin/phlegyas-trust" in self.text
        assert "-m phlegyas.trust_cli" in self.text

    def test_precompiles_so_runs_write_no_bytecode(self):
        assert "compileall" in self.text
        assert "unchecked-hash" in self.text

    def test_smoke_test_proves_the_interpreter_is_inside_the_release(self):
        assert "base_prefix" in self.text

    def test_manifest_is_created_and_verified(self):
        assert "runtime-manifest.sh" in self.text
        assert '"$MANIFEST_SH" create' in self.text
        assert '"$MANIFEST_SH" verify' in self.text

    def test_no_docs_mention_the_removed_override(self):
        for path in [
            REPO_ROOT / "deploy" / "README.md",
            *sorted((REPO_ROOT / "skills").rglob("*.md")),
        ]:
            assert "PHLEGYAS_BASE_PYTHON" not in path.read_text(), path


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(
        [
            "git",
            *("-c", "user.name=t", "-c", "user.email=t@t"),
            # Never sign in throwaway repos (the user's global config may sign
            # with gitsign, which waits for a browser login).
            *("-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false"),
            *args,
        ],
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


def _release_in(repo: Path, ref: str, home: Path, **extra: str) -> subprocess.CompletedProcess:
    env = _env(home)
    env["PATH"] = os.environ.get("PATH", env["PATH"])
    # The scratch repo is its own release remote unless a test says otherwise.
    env["PHLEGYAS_RELEASE_REMOTE"] = str(repo)
    env["PHLEGYAS_RELEASE_BRANCH"] = _git(repo, "rev-parse", "--abbrev-ref", "HEAD")
    env.update(extra)
    return subprocess.run(
        ["/bin/bash", str(repo / "scripts" / "release-runtime.sh"), ref],
        capture_output=True,
        text=True,
        env=env,
        cwd=repo,
        timeout=900,
    )


class TestReleaseRefMustBeOnReleaseBranch:
    """Only commits already on the release branch of the release remote can be built.

    Any process running as the user can commit (or tag) locally, or repoint
    `origin`; neither may turn unreviewed code into the guard.
    """

    @pytest.fixture
    def remote_and_clone(self, tmp_path, scratch_repo):
        branch = _git(scratch_repo, "rev-parse", "--abbrev-ref", "HEAD")
        remote = tmp_path / "remote.git"
        _git(tmp_path, "clone", "-q", "--bare", str(scratch_repo), str(remote))
        return remote, branch

    def _home(self, tmp_path) -> Path:
        home = tmp_path / "home"
        home.mkdir(exist_ok=True)
        return home

    def test_local_only_commit_is_refused(self, tmp_path, scratch_repo, remote_and_clone):
        remote, branch = remote_and_clone
        _git(scratch_repo, "commit", "-q", "--no-verify", "--allow-empty", "-m", "unreviewed")
        home = self._home(tmp_path)
        proc = _release_in(
            scratch_repo,
            "HEAD",
            home,
            PHLEGYAS_RELEASE_REMOTE=str(remote),
            PHLEGYAS_RELEASE_BRANCH=branch,
        )
        assert proc.returncode != 0
        assert "not on" in proc.stderr
        assert not (home / RUNTIME_REL).exists()

    def test_local_tag_on_unreviewed_commit_is_refused(
        self, tmp_path, scratch_repo, remote_and_clone
    ):
        remote, branch = remote_and_clone
        _git(scratch_repo, "commit", "-q", "--no-verify", "--allow-empty", "-m", "unreviewed")
        _git(scratch_repo, "tag", "-a", "9.9.9", "-m", "9.9.9")
        home = self._home(tmp_path)
        proc = _release_in(
            scratch_repo,
            "9.9.9",
            home,
            PHLEGYAS_RELEASE_REMOTE=str(remote),
            PHLEGYAS_RELEASE_BRANCH=branch,
        )
        assert proc.returncode != 0
        assert not (home / RUNTIME_REL).exists()

    def test_repointed_origin_does_not_help(self, tmp_path, scratch_repo, remote_and_clone):
        """The check fetches the configured URL, not whatever `origin` points at."""
        remote, branch = remote_and_clone
        _git(scratch_repo, "commit", "-q", "--no-verify", "--allow-empty", "-m", "unreviewed")
        _git(scratch_repo, "remote", "add", "origin", str(scratch_repo))
        home = self._home(tmp_path)
        proc = _release_in(
            scratch_repo,
            "HEAD",
            home,
            PHLEGYAS_RELEASE_REMOTE=str(remote),
            PHLEGYAS_RELEASE_BRANCH=branch,
        )
        assert proc.returncode != 0
        assert not (home / RUNTIME_REL).exists()

    def test_unreachable_remote_fails_closed(self, tmp_path, scratch_repo):
        home = self._home(tmp_path)
        proc = _release_in(
            scratch_repo,
            "HEAD",
            home,
            PHLEGYAS_RELEASE_REMOTE=str(tmp_path / "no-such-remote.git"),
        )
        assert proc.returncode != 0
        assert "cannot fetch" in proc.stderr
        assert not (home / RUNTIME_REL).exists()

    def test_default_remote_is_the_upstream_repo(self):
        text = RELEASE.read_text()
        assert "https://github.com/stand-sure-org/phlegyas.git" in text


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

        # The interpreter is the release's own standalone CPython, not a venv base.
        release = current.resolve()
        base = subprocess.run(
            [str(current / "bin" / "python"), "-I", "-c", "import sys; print(sys.base_prefix)"],
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
        assert Path(base).resolve().is_relative_to(release), base
        assert not (release / "pyvenv.cfg").exists()

        # Using the guard (the launches above) changed nothing in the release.
        manifest = REPO_ROOT / "scripts" / "runtime-manifest.sh"
        check = subprocess.run(
            ["/bin/bash", str(manifest), "verify", str(release)], capture_output=True, text=True
        )
        assert check.returncode == 0, check.stderr

        # A release is self-contained: a copy elsewhere still works (as the root
        # installer will rely on) and still matches its manifest.
        copy = tmp_path / "elsewhere" / release.name
        shutil.copytree(release, copy, symlinks=True)
        selftest = subprocess.run(
            [str(copy / "bin" / "python"), "-I", "-m", "phlegyas.guard", "--self-test"],
            capture_output=True,
            text=True,
        )
        assert selftest.returncode == 0, selftest.stderr
        check = subprocess.run(
            ["/bin/bash", str(manifest), "verify", str(copy)], capture_output=True, text=True
        )
        assert check.returncode == 0, check.stderr
        # The trust CLI in bin/ works from the copy too (skills run "$R/phlegyas-trust").
        trust = subprocess.run(
            [str(copy / "bin" / "phlegyas-trust"), "--help"], capture_output=True, text=True
        )
        assert trust.returncode == 0, trust.stderr
        assert "phlegyas-trust" in trust.stdout

        # Re-releasing an existing build only re-tests and re-points (rollback path).
        back = _release_in(scratch_repo, "HEAD~1", home)
        assert back.returncode == 0, back.stderr
        assert "already built" in back.stdout
        assert os.readlink(current).endswith(_git(scratch_repo, "rev-parse", "--short=8", "HEAD~1"))

    def test_built_release_installs_into_a_root_location(self, tmp_path, scratch_repo):
        """deploy/install-runtime.sh on a real build (unprivileged, overridden root)."""
        home = tmp_path / "home"
        home.mkdir()
        assert _release_in(scratch_repo, "HEAD", home).returncode == 0
        root = tmp_path / "Phlegyas" / "runtime"
        proc = subprocess.run(
            [
                "/bin/bash",
                str(REPO_ROOT / "deploy" / "install-runtime.sh"),
                str(home / RUNTIME_REL / "current"),
            ],
            capture_output=True,
            text=True,
            env={"PATH": "/usr/bin:/bin", "PHLEGYAS_RUNTIME_ROOT": str(root)},
            timeout=300,
        )
        assert proc.returncode == 0, proc.stderr
        py = str(root / "current" / "bin" / "python")
        for payload, code in ((DANGEROUS, 2), (SAFE, 0)):
            run = subprocess.run(
                [py, "-I", "-m", "phlegyas.guard"], input=payload, text=True, capture_output=True
            )
            assert run.returncode == code
        base = subprocess.run(
            [py, "-I", "-c", "import sys; print(sys.base_prefix)"],
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
        assert Path(base).resolve().is_relative_to(root.resolve()), base

    def test_tampered_release_is_refused_on_rollback(self, tmp_path, scratch_repo):
        home = tmp_path / "home"
        home.mkdir()
        assert _release_in(scratch_repo, "HEAD~1", home).returncode == 0
        assert _release_in(scratch_repo, "HEAD", home).returncode == 0
        runtime = home / RUNTIME_REL
        old = next(
            p
            for p in (runtime / "releases").iterdir()
            if p.name.endswith(_git(scratch_repo, "rev-parse", "--short=8", "HEAD~1"))
        )
        guard_py = next(old.rglob("site-packages/phlegyas/guard.py"))
        guard_py.write_text(guard_py.read_text() + "\n# tampered\n")
        before = os.readlink(runtime / "current")
        back = _release_in(scratch_repo, "HEAD~1", home)
        assert back.returncode != 0
        assert "manifest" in back.stderr
        assert os.readlink(runtime / "current") == before
