"""
Tier 2 approves Edit and Write only inside the project (or a safe scratch
directory), never into dot-directories, LaunchAgents/LaunchDaemons or
anything outside. Everything else falls through to Tier 3; nothing here is a
deny.

The project is the guard's working directory, resolved with symlinks. A
session started in the home directory (or /) has no project: only the
scratch directories apply.

safe-patterns.json can only loosen Tier 2 when root-owned. An agent can write
~/.claude/safe-patterns.json, so a user-owned file contributes its
``sensitive_files`` (which only tighten) and nothing else.
"""

import json
import os
from pathlib import Path

import pytest

from phlegyas import tier2_safe
from phlegyas.tier2_safe import SafeOperationDetector, SafePatternStore


@pytest.fixture
def project(tmp_path):
    root = tmp_path / "proj"
    (root / "src").mkdir(parents=True)
    return root


@pytest.fixture
def tmp_not_safe(monkeypatch):
    """Escape tests: pytest's tmp_path is under /tmp/ on Linux, and /tmp/ is a
    safe directory, so an escape from the project would land somewhere safe.
    Point the built-in safe directory elsewhere so only the project counts."""
    monkeypatch.setattr(
        SafeOperationDetector, "_BUILTIN_SAFE_WRITE_DIRS", ["/nonexistent-scratch/"]
    )


def safe(detector, tool, path):
    if tool == "Write":
        return detector.is_safe("Write", {"file_path": str(path), "content": "x"})[0]
    return detector.is_safe("Edit", {"file_path": str(path), "old_string": "a", "new_string": "b"})[
        0
    ]


TOOLS = ("Write", "Edit")


# --- inside the project ---------------------------------------------------


@pytest.mark.parametrize("tool", TOOLS)
@pytest.mark.parametrize("rel", ["src/app.py", "README.md", "tests/test_x.py", "new/dir/f.txt"])
def test_project_files_are_safe(project, tool, rel):
    d = SafeOperationDetector(project_root=str(project))
    assert safe(d, tool, rel)
    assert safe(d, tool, project / rel)


@pytest.mark.parametrize("tool", TOOLS)
def test_scratch_tmp_is_safe(project, tool):
    d = SafeOperationDetector(project_root=str(project))
    assert safe(d, tool, "/tmp/phlegyas-test/out.txt")


# --- outside the project --------------------------------------------------


@pytest.mark.parametrize("tool", TOOLS)
@pytest.mark.parametrize(
    "path",
    [
        "../outside.py",
        "../../.bashrc",
        "src/../../escape.py",
        "/etc/hosts",
        "/usr/local/bin/tool",
        "/opt/homebrew/bin/brew",
        "/opt/homebrew/etc/profile.d/x.sh",
        "/Library/LaunchDaemons/x.plist",
        "/tmp/../etc/periodic/daily/x",
        "/tmp/../Users/someone/.zshrc",
    ],
)
def test_paths_outside_the_project_are_not_safe(tmp_not_safe, project, tool, path):
    d = SafeOperationDetector(project_root=str(project))
    assert not safe(d, tool, path), path


@pytest.mark.parametrize("tool", TOOLS)
@pytest.mark.parametrize(
    "rel",
    [
        ".zshrc",
        "Library/LaunchAgents/com.x.plist",
        ".claude/settings.json",
        ".config/fish/config.fish",
        ".local/bin/tool",
    ],
)
def test_home_paths_are_not_safe(tool, rel):
    home = Path.home()
    d = SafeOperationDetector(project_root=str(home / "some-project"))
    assert not safe(d, tool, home / rel), rel


@pytest.mark.parametrize("tool", TOOLS)
def test_a_session_in_home_has_no_project(tool):
    home = Path.home()
    d = SafeOperationDetector(project_root=str(home))
    assert not safe(d, tool, home / "notes.txt")
    assert not safe(d, tool, "notes.txt")
    assert not safe(d, tool, home / "Library/LaunchAgents/com.x.plist")


@pytest.mark.parametrize("tool", TOOLS)
def test_a_session_at_root_has_no_project(tool):
    d = SafeOperationDetector(project_root="/")
    assert not safe(d, tool, "/etc/hosts")
    assert not safe(d, tool, "Users/x/notes.txt")


# --- inside the project, but not safe -------------------------------------


@pytest.mark.parametrize("tool", TOOLS)
@pytest.mark.parametrize(
    "rel",
    [
        ".git/hooks/pre-commit",
        ".git/config",
        ".claude/settings.json",
        ".claude/settings.local.json",
        ".envrc",
        ".vscode/tasks.json",
        ".github/workflows/ci.yml",
        "src/.hidden/x.py",
        "Library/LaunchAgents/com.x.plist",
        "LaunchDaemons/x.plist",
    ],
)
def test_dot_and_launchd_paths_in_the_project_are_not_safe(project, tool, rel):
    d = SafeOperationDetector(project_root=str(project))
    assert not safe(d, tool, rel), rel
    assert not safe(d, tool, project / rel), rel


@pytest.mark.parametrize("tool", TOOLS)
def test_dot_paths_in_tmp_are_not_safe(project, tool):
    d = SafeOperationDetector(project_root=str(project))
    assert not safe(d, tool, "/tmp/x/.git/hooks/post-checkout")


@pytest.mark.parametrize("tool", TOOLS)
def test_a_symlink_out_of_the_project_is_not_safe(tmp_not_safe, project, tmp_path, tool):
    outside = tmp_path / "outside"
    outside.mkdir()
    (project / "link").symlink_to(outside)
    d = SafeOperationDetector(project_root=str(project))
    assert not safe(d, tool, "link/f.txt")
    assert not safe(d, tool, project / "link" / "f.txt")


@pytest.mark.parametrize("tool", TOOLS)
def test_project_under_a_dot_directory_still_works(tmp_path, tool):
    """Only the components below the project are checked for dots."""
    root = tmp_path / ".config" / "proj"
    root.mkdir(parents=True)
    d = SafeOperationDetector(project_root=str(root))
    assert safe(d, tool, "src/app.py")


@pytest.mark.parametrize("tool", TOOLS)
def test_project_root_through_a_symlink(tmp_path, tool):
    real = tmp_path / "real"
    real.mkdir()
    (tmp_path / "alias").symlink_to(real)
    d = SafeOperationDetector(project_root=str(tmp_path / "alias"))
    assert safe(d, tool, "src/app.py")
    assert safe(d, tool, real / "src" / "app.py")


@pytest.mark.parametrize("tool", TOOLS)
def test_sensitive_files_still_rejected(project, tool):
    d = SafeOperationDetector(project_root=str(project))
    assert not safe(d, tool, "config/secrets.json")
    assert not safe(d, tool, "package-lock.json")


@pytest.mark.parametrize("tool", TOOLS)
@pytest.mark.parametrize("bad", ["", "\x00", "src/\x00x.py"])
def test_unusable_paths_are_not_safe(project, tool, bad):
    d = SafeOperationDetector(project_root=str(project))
    assert not safe(d, tool, bad)


def test_default_project_is_the_working_directory(tmp_not_safe, project, monkeypatch):
    monkeypatch.chdir(project)
    d = SafeOperationDetector()
    assert safe(d, "Edit", "src/app.py")
    assert not safe(d, "Edit", "../elsewhere.py")


# --- safe-patterns.json ownership -----------------------------------------


def write_store(path, patterns):
    path.write_text(json.dumps({"version": 1, "patterns": patterns}))
    return path


LOOSENING = {
    "safe_bash": [{"regex": "^kubectl\\s+get\\s+pods$", "category": "k8s"}],
    "safe_tools": ["mcp__custom__read"],
    "safe_write_dirs": ["/opt/outputs/"],
    "sensitive_files": ["prod.yaml"],
}


def test_user_owned_store_only_tightens(tmp_path, monkeypatch):
    monkeypatch.setattr(tier2_safe, "SAFE_PATTERNS_REQUIRED_UID", os.getuid() + 1)
    store = SafePatternStore(store_path=write_store(tmp_path / "sp.json", LOOSENING))
    assert store.bash_patterns == []
    assert store.tool_names == set()
    assert store.write_dirs == []
    assert store.sensitive_files == ["prod.yaml"]
    assert any("not root-owned" in n for n in store.notes)


def test_owned_store_loads_everything(tmp_path, monkeypatch):
    monkeypatch.setattr(tier2_safe, "SAFE_PATTERNS_REQUIRED_UID", os.getuid())
    store = SafePatternStore(store_path=write_store(tmp_path / "sp.json", LOOSENING))
    assert len(store.bash_patterns) == 1
    assert store.tool_names == {"mcp__custom__read"}
    assert store.write_dirs == ["/opt/outputs/"]
    assert store.sensitive_files == ["prod.yaml"]


def test_group_writable_store_only_tightens(tmp_path, monkeypatch):
    monkeypatch.setattr(tier2_safe, "SAFE_PATTERNS_REQUIRED_UID", os.getuid())
    path = write_store(tmp_path / "sp.json", LOOSENING)
    path.chmod(0o664)
    store = SafePatternStore(store_path=path)
    assert store.bash_patterns == []
    assert store.sensitive_files == ["prod.yaml"]


def test_symlinked_store_only_tightens(tmp_path, monkeypatch):
    monkeypatch.setattr(tier2_safe, "SAFE_PATTERNS_REQUIRED_UID", os.getuid())
    real = write_store(tmp_path / "real.json", LOOSENING)
    link = tmp_path / "sp.json"
    link.symlink_to(real)
    store = SafePatternStore(store_path=link)
    assert store.bash_patterns == []
    assert store.tool_names == set()


def test_user_owned_store_cannot_approve_a_write(tmp_path, monkeypatch, project):
    monkeypatch.setattr(tier2_safe, "SAFE_PATTERNS_REQUIRED_UID", os.getuid() + 1)
    store = SafePatternStore(store_path=write_store(tmp_path / "sp.json", LOOSENING))
    d = SafeOperationDetector(user_store=store, project_root=str(project))
    assert not safe(d, "Write", "/opt/outputs/report.txt")


def test_owned_store_write_dirs_still_skip_dot_paths(tmp_not_safe, tmp_path, monkeypatch, project):
    monkeypatch.setattr(tier2_safe, "SAFE_PATTERNS_REQUIRED_UID", os.getuid())
    out = tmp_path / "outputs"
    out.mkdir()
    store = SafePatternStore(
        store_path=write_store(tmp_path / "sp.json", {"safe_write_dirs": [str(out) + "/"]})
    )
    d = SafeOperationDetector(user_store=store, project_root=str(project))
    assert safe(d, "Write", out / "report.txt")
    assert not safe(d, "Write", out / ".git" / "config")
    assert not safe(d, "Write", str(out) + "/../escape.txt")


# --- a project root that is itself a sensitive place ----------------------


@pytest.mark.parametrize("tool", TOOLS)
@pytest.mark.parametrize(
    "root, target",
    [
        (".claude", ".claude/settings.json"),
        (".claude", ".claude/hooks/agent-git-guarded.sh"),
        (".claude/projects", ".claude/projects/x/memory/MEMORY.md"),
        (".config/fish", ".config/fish/config.fish"),
        (".ssh", ".ssh/config"),
        ("Library/LaunchAgents", "Library/LaunchAgents/com.x.plist"),
        ("Library", "Library/Preferences/com.x.plist"),
    ],
)
def test_a_project_in_a_home_dot_dir_or_library_has_no_project(tool, root, target):
    home = Path.home()
    d = SafeOperationDetector(project_root=str(home / root))
    assert not safe(d, tool, home / target), target
    assert not safe(d, tool, os.path.relpath(home / target, home / root)), target


@pytest.mark.parametrize("tool", TOOLS)
@pytest.mark.parametrize(
    "root, target",
    [
        ("/opt/homebrew", "/opt/homebrew/bin/brew"),
        ("/opt/homebrew/etc", "/opt/homebrew/etc/profile"),
        ("/usr/local", "/usr/local/bin/tool"),
        ("/Library/LaunchDaemons", "/Library/LaunchDaemons/x.plist"),
        ("/Library/Application Support/Phlegyas", "/Library/Application Support/Phlegyas/p.json"),
        ("/etc", "/etc/hosts"),
        ("/Applications", "/Applications/X.app/Contents/Info.plist"),
    ],
)
def test_a_project_in_a_system_location_has_no_project(tool, root, target):
    d = SafeOperationDetector(project_root=root)
    assert not safe(d, tool, target), target


@pytest.mark.parametrize("tool", TOOLS)
def test_a_project_under_a_launchd_folder_has_no_project(tmp_path, tool):
    root = tmp_path / "LaunchAgents" / "proj"
    root.mkdir(parents=True)
    d = SafeOperationDetector(project_root=str(root))
    assert not safe(d, tool, "src/app.py")


@pytest.mark.parametrize("tool", TOOLS)
def test_a_worktree_under_a_repo_claude_dir_is_still_a_project(tool):
    """Claude Code puts agent worktrees in <repo>/.claude/worktrees/<name>."""
    root = Path.home() / "services" / "repo" / ".claude" / "worktrees" / "agent-1"
    d = SafeOperationDetector(project_root=str(root))
    assert safe(d, tool, "src/app.py")
    assert not safe(d, tool, ".claude/settings.json")
