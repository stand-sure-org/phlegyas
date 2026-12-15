"""deploy/install-deny-patterns.sh: validate, then install deny-patterns.json.

A human runs the root-owned copy with sudo:

    sudo "/Library/Application Support/Phlegyas/libexec/install-deny-patterns.sh" FILE

It copies FILE into a private folder, validates the copy with the installed
runtime (as `nobody`), keeps the current file as deny-patterns.prev.json if
that one is valid, and renames the copy into place. An invalid file is refused
and nothing changes.

These tests run unprivileged against PHLEGYAS_BASE=<tmp>; ownership changes and
the drop to `nobody` only happen when running as root.
"""

from __future__ import annotations

import json
import stat
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
INSTALL = REPO_ROOT / "deploy" / "install-deny-patterns.sh"

pytestmark = pytest.mark.skipif(
    sys.platform != "darwin", reason="install-deny-patterns.sh runs only on macOS"
)

RULE = {"command": ["mytool", "hooks", "install-global"], "reason": "needs a human"}
GOOD = json.dumps({"version": 1, "deny": [RULE]})
GOOD2 = json.dumps({"version": 1, "deny": [RULE, {"command": ["mytool", "db", "drop"]}]})


@pytest.fixture
def base(tmp_path) -> Path:
    """A fake Phlegyas folder whose runtime python is this test venv's."""
    b = tmp_path / "Phlegyas"
    rel = b / "runtime" / "releases" / "0.9.1-abc"
    (rel / "bin").mkdir(parents=True)
    (rel / "python" / "bin").mkdir(parents=True)
    py = rel / "python" / "bin" / "python3"  # bin/python is a symlink, as in a real runtime
    # Runs this checkout's phlegyas (the venv may point at another checkout).
    code = (
        "import sys, runpy; sys.path.insert(0, sys.argv.pop(1)); m = sys.argv[3]; "
        "sys.argv = [m] + sys.argv[4:]; runpy.run_module(m, run_name='__main__', alter_sys=True)"
    )
    py.write_text(f'#!/bin/sh\nexec "{sys.executable}" -I -c "{code}" "{REPO_ROOT}" "$@"\n')
    py.chmod(0o755)
    (rel / "bin" / "python").symlink_to("../python/bin/python3")
    (b / "runtime" / "current").symlink_to("releases/0.9.1-abc")
    return b


def _src(tmp_path: Path, content: str, name: str = "new.json") -> Path:
    p = tmp_path / name
    p.write_text(content)
    return p


def _install(src, base: Path | None, *args: str) -> subprocess.CompletedProcess:
    env = {"PATH": "/usr/bin:/bin", "HOME": "/nonexistent"}
    if base is not None:
        env["PHLEGYAS_BASE"] = str(base)
    return subprocess.run(
        ["/bin/bash", str(INSTALL), *([str(src)] if src is not None else []), *args],
        capture_output=True,
        text=True,
        env=env,
        timeout=60,
    )


def _leftovers(base: Path) -> list[str]:
    return sorted(p.name for p in base.iterdir() if p.name.startswith(".deny"))


def test_installs_a_valid_file(tmp_path, base):
    proc = _install(_src(tmp_path, GOOD), base)
    assert proc.returncode == 0, proc.stderr
    live = base / "deny-patterns.json"
    assert live.read_text() == GOOD
    assert stat.S_IMODE(live.stat().st_mode) == 0o644
    assert not (base / "deny-patterns.prev.json").exists()  # nothing to keep yet
    assert "1 rule" in proc.stdout
    assert _leftovers(base) == []


def test_refuses_an_invalid_file_and_changes_nothing(tmp_path, base):
    assert _install(_src(tmp_path, GOOD), base).returncode == 0
    proc = _install(_src(tmp_path, '{"version": 1, "deny": [{"command": []}]}', "bad.json"), base)
    assert proc.returncode != 0
    assert "deny[0]" in proc.stderr
    assert (base / "deny-patterns.json").read_text() == GOOD
    assert not (base / "deny-patterns.prev.json").exists()
    assert _leftovers(base) == []


def test_keeps_the_current_file_as_previous(tmp_path, base):
    assert _install(_src(tmp_path, GOOD), base).returncode == 0
    assert _install(_src(tmp_path, GOOD2, "two.json"), base).returncode == 0
    assert (base / "deny-patterns.json").read_text() == GOOD2
    assert (base / "deny-patterns.prev.json").read_text() == GOOD


def test_a_broken_live_file_never_becomes_the_previous(tmp_path, base):
    assert _install(_src(tmp_path, GOOD), base).returncode == 0
    assert _install(_src(tmp_path, GOOD2, "two.json"), base).returncode == 0
    (base / "deny-patterns.json").write_text("{ hand-edited and broken")
    good3 = json.dumps({"version": 1, "deny": []})
    proc = _install(_src(tmp_path, good3, "three.json"), base)
    assert proc.returncode == 0, proc.stderr
    assert (base / "deny-patterns.json").read_text() == good3
    # GOOD2 was overwritten by the broken edit; the last good previous is still GOOD.
    assert (base / "deny-patterns.prev.json").read_text() == GOOD
    assert "not kept" in proc.stdout


def test_the_guard_reads_what_it_installs(tmp_path, base, monkeypatch):
    from phlegyas import tier1_deny

    assert _install(_src(tmp_path, GOOD), base).returncode == 0
    assert tier1_deny.parse((base / "deny-patterns.json").read_bytes())[0].command[0] == "mytool"


def test_default_location_needs_root(tmp_path):
    proc = _install(_src(tmp_path, GOOD), None)
    assert proc.returncode != 0
    assert "needs root" in proc.stderr


def test_usage(base):
    assert _install(None, base).returncode == 64


def test_missing_source(tmp_path, base):
    proc = _install(tmp_path / "absent.json", base)
    assert proc.returncode != 0
    assert not (base / "deny-patterns.json").exists()


def test_a_runtime_without_the_checker_is_refused(tmp_path, base):
    py = base / "runtime" / "current" / "bin" / "python"
    py.write_text("#!/bin/sh\nexit 0\n")  # like `python -m` on a module with no main
    proc = _install(_src(tmp_path, GOOD), base)
    assert proc.returncode != 0
    assert "upgrade" in proc.stderr
    assert not (base / "deny-patterns.json").exists()


def test_needs_an_installed_runtime(tmp_path, base):
    (base / "runtime" / "current").unlink()
    proc = _install(_src(tmp_path, GOOD), base)
    assert proc.returncode != 0
    assert "runtime" in proc.stderr
    assert not (base / "deny-patterns.json").exists()


def test_root_checks_the_resolved_python_not_the_symlink():
    # A runtime's bin/python is a symlink; check_root_owned refuses symlinks, so
    # as root it must check (and run) the resolved interpreter.
    text = INSTALL.read_text()
    assert 'PY=$(realpath "$PY")' in text
    assert text.index('PY=$(realpath "$PY")') < text.index('check_root_owned "$PY"')
