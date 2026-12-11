"""
Which directory is the project, for Tier 2's Edit/Write scope.

The guard's working directory follows the agent's ``cd``, so an agent can make
almost any directory its working directory. The project is therefore the
nearest directory at or above it, below the home directory, that holds a
``.git`` (a directory, or the file a worktree has). A deny-list then removes
places that are never a project, compared case-insensitively on macOS.

Most cases come from agy's adversarial review of #38.
"""

import os
import sys
from pathlib import Path

import pytest

from phlegyas import tier2_safe
from phlegyas.tier2_safe import SafeOperationDetector, SafePatternStore

TOOLS = ("Write", "Edit")
darwin_only = pytest.mark.skipif(sys.platform != "darwin", reason="case-insensitive APFS")


def safe(detector, tool, path):
    if tool == "Write":
        return detector.is_safe("Write", {"file_path": str(path), "content": "x"})[0]
    return detector.is_safe("Edit", {"file_path": str(path), "old_string": "a", "new_string": "b"})[
        0
    ]


def make_repo(path: Path) -> Path:
    (path / ".git" / "hooks").mkdir(parents=True)
    (path / ".git" / "HEAD").write_text("ref: refs/heads/main\n")
    (path / ".github" / "workflows").mkdir(parents=True)
    (path / ".claude").mkdir()
    (path / ".vscode").mkdir()
    (path / "src").mkdir()
    return path


@pytest.fixture(autouse=True)
def tmp_not_safe(monkeypatch):
    """pytest's tmp_path is under /tmp/ on Linux, and /tmp/ is a safe
    directory. These tests are about the project, so take /tmp/ out."""
    monkeypatch.setattr(SafeOperationDetector, "_BUILTIN_SAFE_WRITE_DIRS", ["/nonexistent/"])


@pytest.fixture
def repo(tmp_path):
    return make_repo(tmp_path / "repo")


@pytest.fixture
def fake_home(tmp_path, monkeypatch):
    home = tmp_path / "Home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    return home


# --- the project is the enclosing repository ------------------------------


@pytest.mark.parametrize("tool", TOOLS)
def test_a_subdirectory_of_a_repo_has_the_repo_as_project(repo, tool):
    d = SafeOperationDetector(project_root=str(repo / "src"))
    assert safe(d, tool, repo / "README.md")
    assert safe(d, tool, "app.py")  # relative to the working directory
    assert safe(d, tool, repo / "src" / "app.py")


@pytest.mark.parametrize("tool", TOOLS)
def test_relative_paths_resolve_against_the_working_directory(repo, tool, tmp_path):
    d = SafeOperationDetector(project_root=str(repo / "src"))
    # ../../x from src lands outside the repo, not in it.
    assert not safe(d, tool, "../../outside.py")


@pytest.mark.parametrize("tool", TOOLS)
def test_a_directory_without_a_repo_has_no_project(tmp_path, tool, monkeypatch):
    plain = tmp_path / "plain"
    plain.mkdir()
    d = SafeOperationDetector(project_root=str(plain))
    assert not safe(d, tool, plain / "notes.txt")


@pytest.mark.parametrize("tool", TOOLS)
def test_a_worktree_with_a_git_file_is_its_own_project(repo, tool):
    wt = repo / ".claude" / "worktrees" / "agent-1"
    (wt / "src").mkdir(parents=True)
    (wt / ".git").write_text("gitdir: ../../../.git/worktrees/agent-1\n")
    d = SafeOperationDetector(project_root=str(wt))
    assert safe(d, tool, wt / "src" / "app.py")
    assert not safe(d, tool, wt / ".claude" / "settings.json")
    assert not safe(d, tool, repo / ".claude" / "settings.json")


# --- finding 1: a working directory inside a dot-directory ----------------


@pytest.mark.parametrize("tool", TOOLS)
@pytest.mark.parametrize(
    "cwd, target",
    [
        (".git/hooks", "pre-commit"),
        (".git", "config"),
        (".claude", "settings.local.json"),
        (".github/workflows", "ci.yml"),
        (".vscode", "tasks.json"),
    ],
)
def test_cd_into_a_dot_directory_does_not_make_it_the_project(repo, tool, cwd, target):
    d = SafeOperationDetector(project_root=str(repo / cwd))
    assert not safe(d, tool, target)
    assert not safe(d, tool, repo / cwd / target)


@pytest.mark.parametrize("tool", TOOLS)
def test_a_repo_inside_a_dot_directory_is_not_a_project(tmp_path, tool):
    """`git init` inside .git/hooks or ~/.config must not create a project."""
    inner = make_repo(tmp_path / "repo" / ".git" / "hooks")
    d = SafeOperationDetector(project_root=str(inner))
    assert not safe(d, tool, inner / "pre-commit")
    dotted = make_repo(tmp_path / ".config" / "proj")
    d = SafeOperationDetector(project_root=str(dotted))
    assert not safe(d, tool, dotted / "src" / "app.py")


@pytest.mark.parametrize("tool", TOOLS)
def test_a_dot_repo_outside_home_is_not_a_project(tmp_path, tool):
    root = make_repo(tmp_path / "Repos" / ".claude")
    d = SafeOperationDetector(project_root=str(root))
    assert not safe(d, tool, root / "settings.json")


# --- finding 3: unsafe places that happen to hold a repo ------------------


@pytest.mark.parametrize("tool", TOOLS)
@pytest.mark.parametrize("sub", ["bin", "Applications", "Library", "Library/Preferences"])
def test_home_bin_applications_library_are_not_projects(fake_home, tool, sub):
    root = make_repo(fake_home / sub)
    d = SafeOperationDetector(project_root=str(root))
    assert not safe(d, tool, root / "git")
    assert not safe(d, tool, "git")


@pytest.mark.parametrize("tool", TOOLS)
def test_home_itself_is_not_a_project_even_with_a_repo(fake_home, tool):
    make_repo(fake_home)
    d = SafeOperationDetector(project_root=str(fake_home))
    assert not safe(d, tool, fake_home / "notes.txt")
    d = SafeOperationDetector(project_root=str(fake_home / "src"))
    assert not safe(d, tool, fake_home / "notes.txt")


@pytest.mark.parametrize("tool", TOOLS)
def test_an_ancestor_of_a_system_root_is_not_a_project(tmp_path, monkeypatch, tool):
    """/opt holds /opt/homebrew; /private holds /private/etc."""
    sysroot = tmp_path / "sys" / "homebrew"
    sysroot.mkdir(parents=True)
    monkeypatch.setattr(tier2_safe, "_SYSTEM_ROOTS", (str(sysroot),))
    root = make_repo(tmp_path / "sys")
    d = SafeOperationDetector(project_root=str(root))
    assert not safe(d, tool, sysroot / "bin" / "brew")
    assert not safe(d, tool, root / "src" / "x")


@pytest.mark.parametrize("tool", TOOLS)
def test_a_repo_in_a_system_root_is_not_a_project(tmp_path, monkeypatch, tool):
    """/opt/homebrew is itself a git repository."""
    sysroot = make_repo(tmp_path / "homebrew")
    monkeypatch.setattr(tier2_safe, "_SYSTEM_ROOTS", (str(sysroot),))
    d = SafeOperationDetector(project_root=str(sysroot / "src"))
    assert not safe(d, tool, sysroot / "bin" / "brew")


@pytest.mark.parametrize("tool", TOOLS)
@pytest.mark.parametrize("root", ["/opt", "/private", "/var", "/private/var"])
def test_system_parents_are_not_projects(tool, root, monkeypatch):
    d = SafeOperationDetector(project_root=root)
    assert not safe(d, tool, os.path.join(root, "homebrew", "bin", "brew"))


# --- finding 2: case-insensitive APFS -------------------------------------


@darwin_only
@pytest.mark.parametrize("tool", TOOLS)
@pytest.mark.parametrize("sub", ["library", "LIBRARY/Preferences", "bin", "applications"])
def test_case_changed_home_places_are_not_projects(fake_home, tool, sub):
    make_repo(
        fake_home
        / sub.replace("library", "Library")
        .replace("LIBRARY", "Library")
        .replace("applications", "Applications")
    )
    lower_home = str(fake_home.parent / fake_home.name.lower())
    d = SafeOperationDetector(project_root=os.path.join(lower_home, sub))
    assert not safe(d, tool, os.path.join(lower_home, sub, "x.plist"))


@darwin_only
@pytest.mark.parametrize("tool", TOOLS)
def test_case_changed_home_is_not_a_project(fake_home, tool):
    make_repo(fake_home)
    lower_home = str(fake_home.parent / fake_home.name.lower())
    d = SafeOperationDetector(project_root=lower_home)
    assert not safe(d, tool, os.path.join(lower_home, "notes.txt"))


@darwin_only
@pytest.mark.parametrize("tool", TOOLS)
def test_case_changed_system_root_is_not_a_project(tmp_path, monkeypatch, tool):
    sysroot = make_repo(tmp_path / "Homebrew")
    monkeypatch.setattr(tier2_safe, "_SYSTEM_ROOTS", (str(sysroot),))
    lower = str(tmp_path / "homebrew")
    d = SafeOperationDetector(project_root=lower)
    assert not safe(d, tool, os.path.join(lower, "bin", "brew"))


@darwin_only
@pytest.mark.parametrize("tool", TOOLS)
def test_case_changed_launchd_folder_is_not_a_project(tmp_path, tool):
    root = make_repo(tmp_path / "launchagents" / "proj")
    d = SafeOperationDetector(project_root=str(root))
    assert not safe(d, tool, root / "src" / "x")


# --- finding 5: a symlink to a key file -----------------------------------


@pytest.mark.parametrize("tool", TOOLS)
@pytest.mark.parametrize(
    "secret", ["id_rsa", "server.pem", "tls.key", "secret.yaml", "oauth_token.json"]
)
def test_a_symlink_to_a_secret_in_the_project_is_not_safe(repo, tool, secret):
    (repo / secret).write_text("x")
    (repo / "alias.txt").symlink_to(repo / secret)
    d = SafeOperationDetector(project_root=str(repo))
    assert not safe(d, tool, "alias.txt")
    assert not safe(d, tool, repo / "alias.txt")


# --- finding 4: open runs .command, .terminal and .app files --------------


@pytest.mark.parametrize(
    "command",
    [
        "open /tmp/run.terminal",
        "open /tmp/x.command",
        "open -a Terminal /tmp/x.sh",
        "open Evil.app",
        "open https://x.example/ /tmp/run.terminal",
    ],
)
def test_open_of_a_file_is_not_auto_approved(command):
    assert not SafeOperationDetector(project_root="/tmp").is_safe("Bash", {"command": command})[0]


@pytest.mark.parametrize("command", ["open https://github.com", "open http://localhost:3000/x"])
def test_open_of_a_url_is_auto_approved(command):
    assert SafeOperationDetector(project_root="/tmp").is_safe("Bash", {"command": command})[0]


# --- finding 6: a hard-linked safe-patterns store -------------------------


def test_hardlinked_store_only_tightens(tmp_path, monkeypatch):
    import json

    monkeypatch.setattr(tier2_safe, "SAFE_PATTERNS_REQUIRED_UID", os.getuid())
    real = tmp_path / "old.json"
    real.write_text(
        json.dumps(
            {
                "version": 1,
                "patterns": {
                    "safe_bash": [{"regex": "^make\\s+", "category": "build"}],
                    "sensitive_files": ["prod.yaml"],
                },
            }
        )
    )
    link = tmp_path / "sp.json"
    os.link(real, link)
    store = SafePatternStore(store_path=link)
    assert store.bash_patterns == []
    assert store.sensitive_files == ["prod.yaml"]


# --- agy round 2: a .git that Tier 2's own touch/mkdir can make -----------


@pytest.mark.parametrize("tool", TOOLS)
@pytest.mark.parametrize(
    "kind", ["empty file", "empty dir", "dir with empty HEAD", "dir with bad HEAD"]
)
def test_a_fake_git_does_not_make_a_project(tmp_path, tool, kind):
    root = tmp_path / "Repos"
    (root / "other").mkdir(parents=True)
    if kind == "empty file":
        (root / ".git").write_text("")
    else:
        (root / ".git").mkdir()
        if kind == "dir with empty HEAD":
            (root / ".git" / "HEAD").write_text("")
        elif kind == "dir with bad HEAD":
            (root / ".git" / "HEAD").write_text("hello\n")
    d = SafeOperationDetector(project_root=str(root))
    assert not safe(d, tool, root / "other" / "app.py")


@pytest.mark.parametrize("tool", TOOLS)
def test_a_detached_head_repo_is_a_project(tmp_path, tool):
    root = tmp_path / "repo"
    (root / ".git").mkdir(parents=True)
    (root / ".git" / "HEAD").write_text("a" * 40 + "\n")
    d = SafeOperationDetector(project_root=str(root))
    assert safe(d, tool, root / "app.py")


@pytest.mark.parametrize(
    "command",
    ["touch /x/.git", "mkdir /x/.git", "mkdir -p /x/.git/refs", "touch a .git", "mkdir -p x/.git"],
)
def test_touch_and_mkdir_of_a_git_path_are_not_auto_approved(repo, command):
    command = command.replace("/x/", f"{repo}/")
    detector = SafeOperationDetector(project_root=str(repo))
    assert not detector.is_safe("Bash", {"command": command})[0]


@pytest.mark.parametrize("name", [".git", ".GIT", ".Git"])
def test_a_nested_git_path_is_never_written(repo, name):
    """A sub/.git gitdir file would point git at an agent-written config."""
    detector = SafeOperationDetector(project_root=str(repo))
    assert not detector.is_safe("Write", {"file_path": f"{repo}/sub/{name}", "content": "x"})[0]
    for command in (f"mkdir -p sub/{name}", f"touch sub/{name}"):
        assert not detector.is_safe("Bash", {"command": command})[0], command


# mkdir/touch are safe where Write is (0.6.3): in the project, no dot-directories.
@pytest.mark.parametrize("command", ["touch notes.txt", "mkdir -p build/out", "mkdir github-x"])
def test_ordinary_touch_and_mkdir_still_approved(repo, command):
    assert SafeOperationDetector(project_root=str(repo)).is_safe("Bash", {"command": command})[0]


@pytest.mark.parametrize("command", ["mkdir .github-x", "touch notes.txt"])
def test_touch_and_mkdir_outside_a_project_or_in_a_dot_dir_are_not_approved(command):
    assert not SafeOperationDetector(project_root="/tmp").is_safe("Bash", {"command": command})[0]


@pytest.mark.parametrize("tool", TOOLS)
def test_a_worktree_directly_in_a_dot_claude_is_not_a_project(fake_home, tool):
    wt = fake_home / ".claude" / "worktrees" / "x"
    wt.mkdir(parents=True)
    (wt / ".git").write_text("gitdir: /nowhere\n")
    d = SafeOperationDetector(project_root=str(wt))
    assert not safe(d, tool, wt / "evil.py")


@pytest.mark.parametrize("tool", TOOLS)
def test_a_worktree_under_a_non_repo_is_not_a_project(tmp_path, tool):
    wt = tmp_path / "Repos" / ".claude" / "worktrees" / "x"
    wt.mkdir(parents=True)
    (wt / ".git").write_text("gitdir: /nowhere\n")
    d = SafeOperationDetector(project_root=str(wt))
    assert not safe(d, tool, wt / "evil.py")


@pytest.mark.parametrize("tool", TOOLS)
@pytest.mark.parametrize("name", ["LaunchAgents", "launchdaemons"])
def test_a_worktree_named_like_a_launchd_folder_is_not_a_project(repo, tool, name):
    wt = repo / ".claude" / "worktrees" / name
    wt.mkdir(parents=True)
    (wt / ".git").write_text("gitdir: ../../../.git/worktrees/x\n")
    d = SafeOperationDetector(project_root=str(wt))
    assert not safe(d, tool, wt / "com.x.plist")


@pytest.mark.parametrize("tool", TOOLS)
@pytest.mark.parametrize("sub", ["at", "root", "db", "run", "tmp"])
def test_system_folders_under_private_var_are_not_projects(tmp_path, monkeypatch, tool, sub):
    """Real /private/var/at etc. can't hold a test repo; check the listed roots."""
    assert f"/private/var/{sub}" in tier2_safe._SYSTEM_ROOTS
    sysroot = make_repo(tmp_path / sub)
    monkeypatch.setattr(tier2_safe, "_SYSTEM_ROOTS", (str(sysroot),))
    d = SafeOperationDetector(project_root=str(sysroot))
    assert not safe(d, tool, sysroot / "x")


# --- agy round 2: Read through a symlink to a secret ----------------------


@pytest.mark.parametrize("secret", ["id_rsa", "server.pem", "oauth_token.json"])
def test_read_through_a_symlink_to_a_secret_is_not_auto_approved(repo, secret):
    (repo / secret).write_text("x")
    (repo / "alias.txt").symlink_to(repo / secret)
    d = SafeOperationDetector(project_root=str(repo))
    assert not d.is_safe("Read", {"file_path": str(repo / "alias.txt")})[0]
    assert d.is_safe("Read", {"file_path": str(repo / "src")})[0]
