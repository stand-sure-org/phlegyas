"""deploy/install-runtime.sh: copy a built release into the root-owned runtime.

A human runs it with sudo after scripts/release-runtime.sh has built and tested a
release in their own runtime folder:

    sudo deploy/install-runtime.sh ~/Library/Application\\ Support/phlegyas/runtime/current

It copies the release into /Library/Application Support/Phlegyas/runtime/releases/,
makes it root:wheel and not group/world-writable, strips setuid/setgid, checks the
copy against the release's manifest, smoke-tests the copy as an unprivileged user,
and only then switches `current` atomically.

These tests run unprivileged against PHLEGYAS_RUNTIME_ROOT=<tmp>; ownership
changes and the drop to `nobody` only happen when running as root.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
INSTALL = REPO_ROOT / "deploy" / "install-runtime.sh"
MANIFEST_SH = REPO_ROOT / "scripts" / "runtime-manifest.sh"

DANGEROUS = json.dumps({"tool_name": "Bash", "tool_input": {"command": "rm -rf /"}})
SAFE = json.dumps({"tool_name": "Bash", "tool_input": {"command": "git status"}})

NAME = "0.5.0-abcdef12"

# install-runtime.sh is macOS-only (ditto, BSD chmod -N and ls -le, the system
# perl). On other systems (the Linux CI runners) only the text checks run.
macos_only = pytest.mark.skipif(
    sys.platform != "darwin", reason="install-runtime.sh runs only on macOS"
)


def _staged(tmp_path: Path, name: str = NAME, python: str | None = None) -> Path:
    """A minimal release: bin/python runs this test venv's interpreter."""
    rel = tmp_path / "staging" / name
    (rel / "bin").mkdir(parents=True)
    (rel / "lib").mkdir()
    py = rel / "bin" / "python"
    py.write_text(python or f'#!/bin/sh\nexec "{sys.executable}" "$@"\n')
    py.chmod(0o755)
    (rel / "lib" / "data.txt").write_text("payload\n")
    (rel / "lib" / "link").symlink_to("data.txt")
    (rel / ".phlegyas-release-ok").write_text("abcdef12" + "0" * 32 + "\n")
    subprocess.run(["/bin/bash", str(MANIFEST_SH), "create", str(rel)], check=True)
    return rel


def _expect(rel: Path) -> list[str]:
    names = (".phlegyas-manifest.sha256", ".phlegyas-symlinks")
    return ["--expect", *(hashlib.sha256((rel / n).read_bytes()).hexdigest() for n in names)]


def _install(
    src: Path | str, root: Path | None, *options: str, trace: bool = False, **extra: str
) -> subprocess.CompletedProcess:
    env = {"PATH": "/usr/bin:/bin", "HOME": "/nonexistent"}
    if root is not None:
        env["PHLEGYAS_RUNTIME_ROOT"] = str(root)
    env.update(extra)
    return subprocess.run(
        ["/bin/bash", *(["-x"] if trace else []), str(INSTALL), *options, str(src)],
        capture_output=True,
        text=True,
        env=env,
        timeout=120,
    )


@pytest.fixture
def root(tmp_path) -> Path:
    return tmp_path / "Phlegyas" / "runtime"


def _current(root: Path) -> str:
    return os.readlink(root / "current")


def _me() -> str:
    import pwd

    return pwd.getpwuid(os.getuid()).pw_name


def _acl_lines(tree: Path) -> list[str]:
    """ACL entries anywhere in a tree, as `ls -le` prints them (` 0: user:...`)."""
    out = subprocess.run(
        ["/bin/ls", "-leRa", str(tree)], capture_output=True, text=True, check=True
    ).stdout
    return [line for line in out.splitlines() if re.match(r"^ *\d+: ", line)]


@macos_only
class TestInstall:
    def test_installs_and_switches_current(self, tmp_path, root):
        src = _staged(tmp_path)
        proc = _install(src, root)
        assert proc.returncode == 0, proc.stderr
        assert _current(root) == f"releases/{NAME}"
        dest = root / "releases" / NAME
        assert (dest / "lib" / "data.txt").read_text() == "payload\n"
        assert os.readlink(dest / "lib" / "link") == "data.txt"
        check = subprocess.run(["/bin/bash", str(MANIFEST_SH), "verify", str(dest)])
        assert check.returncode == 0
        assert NAME in proc.stdout

    def test_installed_launcher_entry_works(self, tmp_path, root):
        assert _install(_staged(tmp_path), root).returncode == 0
        py = root / "current" / "bin" / "python"
        for payload, code in ((DANGEROUS, 2), (SAFE, 0)):
            run = subprocess.run(
                [str(py), "-I", "-m", "phlegyas.guard"],
                input=payload,
                text=True,
                capture_output=True,
            )
            assert run.returncode == code, run.stderr

    def test_accepts_the_current_symlink_of_the_user_runtime(self, tmp_path, root):
        _staged(tmp_path)
        link = tmp_path / "staging" / "current"
        link.symlink_to(NAME)
        proc = _install(link, root)
        assert proc.returncode == 0, proc.stderr
        assert _current(root) == f"releases/{NAME}"

    def test_nothing_is_group_or_world_writable_or_setuid(self, tmp_path, root):
        src = _staged(tmp_path)
        loose = src / "lib" / "loose.txt"
        loose.write_text("x")
        loose.chmod(0o666)
        suid = src / "lib" / "suid"
        suid.write_text("x")
        suid.chmod(0o4755)
        subprocess.run(["/bin/bash", str(MANIFEST_SH), "create", str(src)], check=True)
        assert _install(src, root).returncode == 0, "install failed"
        for path in (root / "releases" / NAME).rglob("*"):
            if path.is_symlink():
                continue
            mode = path.lstat().st_mode
            assert not mode & (stat.S_IWGRP | stat.S_IWOTH), path
            assert not mode & (stat.S_ISUID | stat.S_ISGID), path

    def test_acls_and_extended_attributes_are_not_copied(self, tmp_path, root):
        """An ACL survives chown and chmod go-w, and stat's mode string doesn't show it.

        A process running as the user could add one to a staged file, and
        would then be able to rewrite the root-owned copy.
        """
        src = _staged(tmp_path)
        me = _me()
        for path in (src / "lib" / "data.txt", src / "lib"):
            subprocess.run(["/bin/chmod", "+a", f"user:{me} allow write", str(path)], check=True)
        subprocess.run(
            ["/usr/bin/xattr", "-w", "com.phlegyas.test", "x", str(src / "lib" / "data.txt")],
            check=True,
        )
        assert _acl_lines(src), "the test could not set an ACL"
        proc = _install(src, root)
        assert proc.returncode == 0, proc.stderr
        dest = root / "releases" / NAME
        assert _acl_lines(dest) == []
        attrs = subprocess.run(
            ["/usr/bin/xattr", str(dest / "lib" / "data.txt")], capture_output=True, text=True
        ).stdout
        assert "com.phlegyas.test" not in attrs
        assert _acl_lines(root) == []

    def test_second_release_keeps_the_first(self, tmp_path, root):
        assert _install(_staged(tmp_path), root).returncode == 0
        other = _staged(tmp_path, name="0.5.1-12345678")
        assert _install(other, root).returncode == 0
        assert _current(root) == "releases/0.5.1-12345678"
        assert (root / "releases" / NAME).is_dir()
        assert not list(root.glob("current.*"))
        assert not list((root / "releases").glob(".incoming*"))

    def test_reinstalling_an_installed_release_repoints_it(self, tmp_path, root):
        assert _install(_staged(tmp_path), root).returncode == 0
        other = _staged(tmp_path, name="0.5.1-12345678")
        assert _install(other, root).returncode == 0
        back = _install(tmp_path / "staging" / NAME, root)
        assert back.returncode == 0, back.stderr
        assert _current(root) == f"releases/{NAME}"


@macos_only
class TestRefusals:
    def _assert_untouched(self, root: Path, before: str | None):
        if before is None:
            assert not (root / "current").exists()
        else:
            assert _current(root) == before
        releases = root / "releases"
        if releases.exists():
            assert not list(releases.glob(".incoming*"))

    def test_staging_that_does_not_match_its_manifest(self, tmp_path, root):
        src = _staged(tmp_path)
        (src / "lib" / "data.txt").write_text("tampered\n")
        proc = _install(src, root)
        assert proc.returncode != 0
        assert "manifest" in proc.stderr
        self._assert_untouched(root, None)
        assert not (root / "releases" / NAME).exists()

    def test_missing_manifest(self, tmp_path, root):
        src = _staged(tmp_path)
        (src / ".phlegyas-manifest.sha256").unlink()
        assert _install(src, root).returncode != 0
        self._assert_untouched(root, None)

    def test_missing_marker(self, tmp_path, root):
        src = _staged(tmp_path)
        (src / ".phlegyas-release-ok").unlink()
        assert _install(src, root).returncode != 0

    def test_failed_smoke_test_leaves_current_alone(self, tmp_path, root):
        assert _install(_staged(tmp_path), root).returncode == 0
        bad = _staged(tmp_path, name="0.5.1-12345678", python="#!/bin/sh\nexit 0\n")
        proc = _install(bad, root)
        assert proc.returncode != 0
        assert "smoke" in proc.stderr
        self._assert_untouched(root, f"releases/{NAME}")
        assert not (root / "releases" / "0.5.1-12345678").exists()

    def test_crashing_guard_shows_its_error(self, tmp_path, root):
        """A guard that crashes on the dangerous sample must not hide why."""
        crash = (
            "#!/bin/sh\n"
            'case "$*" in *--self-test*) exit 0 ;; esac\n'
            "echo 'ModuleNotFoundError: boom-from-the-guard' >&2\n"
            "exit 1\n"
        )
        proc = _install(_staged(tmp_path, python=crash), root)
        assert proc.returncode != 0
        assert "dangerous sample exited 1" in proc.stderr
        assert "boom-from-the-guard" in proc.stderr

    def test_failed_switch_leaves_no_temp_link(self, tmp_path, root):
        """If the rename fails, the temporary `current.tmp.*` link is removed."""
        (root / "current").mkdir(parents=True)
        (root / "current" / "keep").write_text("x")
        proc = _install(_staged(tmp_path), root)
        assert proc.returncode != 0
        assert not list(root.glob("current.tmp.*"))

    def test_tampered_installed_release_is_not_repointed(self, tmp_path, root):
        assert _install(_staged(tmp_path), root).returncode == 0
        assert _install(_staged(tmp_path, name="0.5.1-12345678"), root).returncode == 0
        installed = root / "releases" / NAME / "lib" / "data.txt"
        installed.write_text("changed\n")
        proc = _install(tmp_path / "staging" / NAME, root)
        assert proc.returncode != 0
        self._assert_untouched(root, "releases/0.5.1-12345678")

    @pytest.mark.parametrize("name", ["bad name", ".hidden", "x;y", "current", "-rf"])
    def test_bad_release_names(self, tmp_path, root, name):
        src = tmp_path / "staging" / name
        src.mkdir(parents=True)
        assert _install(src, root).returncode != 0

    def test_not_a_directory(self, tmp_path, root):
        f = tmp_path / "file"
        f.write_text("")
        assert _install(f, root).returncode != 0
        assert _install(tmp_path / "missing", root).returncode != 0

    def test_usage(self, root):
        proc = subprocess.run(
            ["/bin/bash", str(INSTALL)],
            capture_output=True,
            text=True,
            env={"PATH": "/usr/bin:/bin", "PHLEGYAS_RUNTIME_ROOT": str(root)},
        )
        assert proc.returncode != 0
        assert "usage" in proc.stderr.lower()

    @pytest.mark.skipif(os.geteuid() == 0, reason="checks the non-root refusal")
    def test_default_location_requires_root(self, tmp_path):
        proc = _install(_staged(tmp_path), None)
        assert proc.returncode != 0
        assert "sudo" in proc.stderr

    def test_installed_release_with_an_acl_is_refused(self, tmp_path, root):
        """Rollback re-checks an installed release; an ACL added since then is refused."""
        assert _install(_staged(tmp_path), root).returncode == 0
        assert _install(_staged(tmp_path, name="0.5.1-12345678"), root).returncode == 0
        planted = root / "releases" / NAME / "lib" / "data.txt"
        subprocess.run(["/bin/chmod", "+a", f"user:{_me()} allow write", str(planted)], check=True)
        back = _install(tmp_path / "staging" / NAME, root)
        assert back.returncode != 0
        assert "access control list" in back.stderr
        assert _current(root) == "releases/0.5.1-12345678"


@macos_only
class TestExpectedHashes:
    """--expect: the build that was made, not whatever is in the staging folder now."""

    def _rebuild(self, rel: Path) -> None:
        """Change a staged file and make the release's own manifest agree with it."""
        (rel / "lib" / "data.txt").write_text("changed\n")
        subprocess.run(["/bin/bash", str(MANIFEST_SH), "create", str(rel)], check=True)

    def test_the_expected_release_is_installed(self, tmp_path, root):
        rel = _staged(tmp_path)
        proc = _install(rel, root, *_expect(rel))
        assert proc.returncode == 0, proc.stderr
        assert _current(root) == f"releases/{NAME}"
        assert _install(rel, root, *_expect(rel)).returncode == 0  # and again

    def test_a_changed_release_is_never_put_in_place(self, tmp_path, root):
        first = _staged(tmp_path, name="0.5.1-12345678")
        assert _install(first, root).returncode == 0
        rel = _staged(tmp_path)
        expected = _expect(rel)
        self._rebuild(rel)
        proc = _install(rel, root, *expected)
        assert proc.returncode != 0
        assert "not the release that was built" in proc.stderr
        assert _current(root) == "releases/0.5.1-12345678"
        assert [p.name for p in (root / "releases").iterdir()] == ["0.5.1-12345678"]

    def test_a_different_symlink_list_is_refused(self, tmp_path, root):
        rel = _staged(tmp_path)
        expected = _expect(rel)
        (rel / "lib" / "link").unlink()
        self._rebuild(rel)
        expected[1] = _expect(rel)[1]
        assert _install(rel, root, *expected).returncode != 0
        assert not (root / "current").exists()

    def test_an_installed_release_that_differs_is_not_pointed_at(self, tmp_path, root):
        rel = _staged(tmp_path)
        expected = _expect(rel)
        self._rebuild(rel)
        assert _install(rel, root).returncode == 0
        assert _install(_staged(tmp_path, name="0.5.1-12345678"), root).returncode == 0
        proc = _install(rel, root, *expected)
        assert proc.returncode != 0
        assert "not the release that was built" in proc.stderr
        assert _current(root) == "releases/0.5.1-12345678"

    @pytest.mark.parametrize(
        "options", [["--expect"], ["--expect", "a" * 64], ["--expect", "x", "y"], ["--other"]]
    )
    def test_bad_options_are_refused(self, tmp_path, root, options):
        assert _install(_staged(tmp_path), root, *options).returncode != 0
        assert not root.exists()

    def test_the_copy_stays_private_until_it_is_locked_and_checked(self, tmp_path, root):
        proc = _install(_staged(tmp_path), root, trace=True)
        assert proc.returncode == 0
        steps = [line for line in proc.stderr.splitlines() if ".incoming." in line]

        def at(text: str) -> int:
            return next(i for i, line in enumerate(steps) if text in line)

        assert at("ditto") < at("chmod -R go-w") < at("verify") < at("chmod 755")


class TestScript:
    text = INSTALL.read_text()

    def test_default_location(self):
        assert "/Library/Application Support/Phlegyas/runtime" in self.text

    def test_strips_acls_and_never_follows_links_doing_it(self):
        assert 'chmod -R -N "$1"' in self.text
        assert '/usr/bin/xattr -crs "$1"' in self.text

    def test_rollback_check_also_refuses_setuid_and_setgid(self):
        """Root-only, so a text check: the re-check matches what lock_down strips."""
        assert "-perm +6000" in self.text

    def test_switch_does_not_run_release_code_as_root(self):
        # The atomic rename uses the system perl, never the release's python.
        assert "/usr/bin/perl" in self.text
        assert "os.replace" not in self.text

    def test_smoke_test_drops_privileges(self):
        assert "nobody" in self.text

    def test_owner_and_permissions(self):
        assert "root:wheel" in self.text
        assert "go-w" in self.text

    def test_is_executable_bash(self):
        assert self.text.startswith("#!/bin/bash\n")
        assert os.access(INSTALL, os.X_OK)


class TestRunsOnlyFromARootOwnedCopy:
    """Run as root, the installer must not execute anything a user process could edit.

    Under sudo, a script in the user's checkout (or a `find` early on the user's
    PATH) would run as root. So both scripts fix PATH, and as root the installer
    refuses unless it and the manifest script next to it are root-owned and not
    group- or world-writable, all the way up to /.
    """

    def test_both_scripts_fix_path(self):
        for script in (INSTALL, MANIFEST_SH):
            first_lines = script.read_text().split("set -euo pipefail", 1)[1][:200]
            assert "export PATH=/usr/bin:/bin:/usr/sbin:/sbin" in first_lines, script

    def test_manifest_script_is_found_next_to_the_installer(self):
        text = INSTALL.read_text()
        assert '"$SELF_DIR/runtime-manifest.sh"' in text
        assert "$REPO" not in text

    def test_root_requires_root_owned_scripts(self):
        text = INSTALL.read_text()
        assert "not root-owned" in text
        assert "check_root_owned" in text
        assert "libexec" in text

    @macos_only
    def test_runs_from_a_libexec_style_copy(self, tmp_path, root):
        """The documented layout: both scripts side by side in one directory."""
        libexec = tmp_path / "libexec"
        libexec.mkdir()
        for script in (INSTALL, MANIFEST_SH):
            dest = libexec / script.name
            dest.write_text(script.read_text())
            dest.chmod(0o755)
        src = _staged(tmp_path)
        proc = subprocess.run(
            ["/bin/bash", str(libexec / "install-runtime.sh"), str(src)],
            capture_output=True,
            text=True,
            env={"PATH": "/usr/bin:/bin", "PHLEGYAS_RUNTIME_ROOT": str(root)},
        )
        assert proc.returncode == 0, proc.stderr
        assert _current(root) == f"releases/{NAME}"

    @macos_only
    def test_without_the_manifest_script_it_refuses(self, tmp_path, root):
        lonely = tmp_path / "lonely"
        lonely.mkdir()
        dest = lonely / "install-runtime.sh"
        dest.write_text(INSTALL.read_text())
        dest.chmod(0o755)
        proc = subprocess.run(
            ["/bin/bash", str(dest), str(_staged(tmp_path))],
            capture_output=True,
            text=True,
            env={"PATH": "/usr/bin:/bin", "PHLEGYAS_RUNTIME_ROOT": str(root)},
        )
        assert proc.returncode != 0
        assert "runtime-manifest.sh" in proc.stderr

    @macos_only
    def test_a_find_on_the_callers_path_is_ignored(self, tmp_path, root):
        trap = tmp_path / "evil-bin"
        trap.mkdir()
        marker = tmp_path / "pwned"
        for tool in ("find", "shasum", "sort", "chmod", "ditto", "mv", "ln"):
            fake = trap / tool
            fake.write_text(f"#!/bin/sh\ntouch {marker}\nexit 1\n")
            fake.chmod(0o755)
        proc = _install(_staged(tmp_path), root, PATH=f"{trap}:/usr/bin:/bin")
        assert proc.returncode == 0, proc.stderr
        assert not marker.exists()
