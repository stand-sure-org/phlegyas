"""scripts/runtime-manifest.sh: a release's file and symlink inventory.

`create` writes two files into the release:
  .phlegyas-manifest.sha256   `shasum -a 256` lines for every regular file
  .phlegyas-symlinks          one `<path>\\t<target>` line per symlink
`verify` fails on any changed, missing or unlisted file or symlink, and on a
symlink whose target leaves the tree. The format is plain `shasum` so a root
installer can check a copy with /usr/bin/shasum, never with code from the copy.
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT = REPO_ROOT / "scripts" / "runtime-manifest.sh"
MANIFEST = ".phlegyas-manifest.sha256"
SYMLINKS = ".phlegyas-symlinks"


def _run(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["/bin/bash", str(SCRIPT), *args],
        capture_output=True,
        text=True,
        env={"PATH": "/usr/bin:/bin", "HOME": "/nonexistent"},
        timeout=60,
    )


@pytest.fixture
def tree(tmp_path) -> Path:
    root = tmp_path / "release"
    (root / "python" / "bin").mkdir(parents=True)
    (root / "python" / "lib" / "pkg").mkdir(parents=True)
    (root / "python" / "bin" / "python3.13").write_text("#!/bin/sh\necho py\n")
    (root / "python" / "bin" / "python3.13").chmod(0o755)
    (root / "python" / "bin" / "python3").symlink_to("python3.13")
    (root / "python" / "lib" / "pkg" / "mod.py").write_text("X = 1\n")
    (root / "python" / "lib" / "pkg" / "name with space.txt").write_text("ok\n")
    (root / "bin").mkdir()
    (root / "bin" / "python").symlink_to("../python/bin/python3")
    (root / ".phlegyas-release-ok").write_text("sha\n")
    return root


def _create(tree: Path) -> None:
    proc = _run("create", str(tree))
    assert proc.returncode == 0, proc.stderr


def _verify(tree: Path) -> subprocess.CompletedProcess:
    return _run("verify", str(tree))


class TestCreate:
    def test_writes_shasum_lines_for_every_file(self, tree):
        _create(tree)
        lines = (tree / MANIFEST).read_text().splitlines()
        paths = sorted(line.split("  ", 1)[1] for line in lines)
        assert paths == [
            "./python/bin/python3.13",
            "./python/lib/pkg/mod.py",
            "./python/lib/pkg/name with space.txt",
        ]
        assert all(len(line.split("  ", 1)[0]) == 64 for line in lines)

    def test_marker_and_manifest_files_are_not_listed(self, tree):
        _create(tree)
        text = (tree / MANIFEST).read_text()
        assert ".phlegyas-release-ok" not in text
        assert MANIFEST not in text
        assert SYMLINKS not in text

    def test_symlinks_are_listed_with_targets(self, tree):
        _create(tree)
        assert sorted((tree / SYMLINKS).read_text().splitlines()) == [
            "./bin/python\t../python/bin/python3",
            "./python/bin/python3\tpython3.13",
        ]

    def test_plain_shasum_can_check_it(self, tree):
        _create(tree)
        proc = subprocess.run(
            ["/usr/bin/shasum", "-a", "256", "-c", "--quiet", MANIFEST],
            cwd=tree,
            capture_output=True,
            text=True,
        )
        assert proc.returncode == 0, proc.stdout + proc.stderr

    def test_refuses_a_symlink_leaving_the_tree(self, tree, tmp_path):
        (tree / "python" / "escape").symlink_to(tmp_path)
        proc = _run("create", str(tree))
        assert proc.returncode != 0
        assert "escape" in proc.stderr

    @pytest.mark.parametrize("name", ["bad\nname.py", "bad\tname.py", "bad\\name.py"])
    @pytest.mark.parametrize("kind", ["file", "dir"])
    def test_refuses_control_characters_and_backslashes_in_names(self, tree, name, kind):
        """A newline, tab or backslash would make a manifest line ambiguous."""
        path = tree / "python" / "lib" / name
        if kind == "file":
            path.write_text("x\n")
        else:
            path.mkdir()
        proc = _run("create", str(tree))
        assert proc.returncode != 0
        assert "unsupported character in path" in proc.stderr
        assert "bad" in proc.stderr
        assert not (tree / MANIFEST).exists()

    def test_many_unusual_entries_still_fail_with_a_message(self, tree):
        """Under pipefail, `find | head -n 1` could kill find and exit with no message."""
        for i in range(2000):
            (tree / "python" / "lib" / f"bad\nname{i}").write_text("x")
        proc = _run("create", str(tree))
        assert proc.returncode != 0
        assert "unsupported character in path" in proc.stderr

    def test_refuses_a_tree_with_no_files(self, tmp_path):
        """With no files, `xargs shasum` would hash stdin instead."""
        empty = tmp_path / "empty"
        empty.mkdir()
        proc = subprocess.run(
            ["/bin/bash", str(SCRIPT), "create", str(empty)],
            input="not a release\n",
            capture_output=True,
            text=True,
            env={"PATH": "/usr/bin:/bin", "HOME": "/nonexistent"},
            timeout=60,
        )
        assert proc.returncode != 0
        assert "no files" in proc.stderr
        assert not (empty / MANIFEST).exists()

    def test_refuses_an_absolute_symlink(self, tree):
        (tree / "python" / "abs").symlink_to(tree / "python" / "bin" / "python3.13")
        assert _run("create", str(tree)).returncode != 0


class TestVerify:
    def test_unchanged_tree_verifies(self, tree):
        _create(tree)
        proc = _verify(tree)
        assert proc.returncode == 0, proc.stderr

    def test_changed_file_fails(self, tree):
        _create(tree)
        (tree / "python" / "lib" / "pkg" / "mod.py").write_text("X = 2\n")
        assert _verify(tree).returncode != 0

    def test_missing_file_fails(self, tree):
        _create(tree)
        (tree / "python" / "lib" / "pkg" / "mod.py").unlink()
        assert _verify(tree).returncode != 0

    def test_unlisted_file_fails(self, tree):
        _create(tree)
        (tree / "python" / "lib" / "pkg" / "extra.py").write_text("")
        proc = _verify(tree)
        assert proc.returncode != 0
        assert "extra.py" in proc.stderr

    def test_new_pycache_fails(self, tree):
        """Runs must not write bytecode into a release: the build precompiles."""
        _create(tree)
        cache = tree / "python" / "lib" / "pkg" / "__pycache__"
        cache.mkdir()
        (cache / "mod.cpython-313.pyc").write_bytes(b"\0")
        assert _verify(tree).returncode != 0

    def test_retargeted_symlink_fails(self, tree):
        _create(tree)
        link = tree / "bin" / "python"
        link.unlink()
        link.symlink_to("../python/bin/python3.13")
        assert _verify(tree).returncode != 0

    def test_unlisted_symlink_fails(self, tree):
        _create(tree)
        (tree / "python" / "bin" / "python3x").symlink_to("python3.13")
        assert _verify(tree).returncode != 0

    def test_file_replaced_by_symlink_fails(self, tree, tmp_path):
        _create(tree)
        target = tree / "python" / "lib" / "pkg" / "mod.py"
        elsewhere = tmp_path / "mod.py"
        elsewhere.write_text("X = 1\n")  # same content, so only the type differs
        target.unlink()
        target.symlink_to(elsewhere)
        assert _verify(tree).returncode != 0

    def test_missing_manifest_fails(self, tree):
        assert _verify(tree).returncode != 0

    def test_bad_usage(self, tree):
        assert _run("frobnicate", str(tree)).returncode != 0
        assert _run("verify").returncode != 0
        assert _run("verify", str(tree / "nope")).returncode != 0


def test_script_is_executable_bash():
    assert SCRIPT.read_text().startswith("#!/bin/bash\n")
    assert os.access(SCRIPT, os.X_OK)
