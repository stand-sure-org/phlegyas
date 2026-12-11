"""
Round-3 finding 1 (Read/Grep/Glob) and finding 4 (nested worktree walk).

Read, Grep and Glob are checked on the path they actually reach: a relative
path joined to the working directory, a missing path meaning the working
directory, every value of a list, and Glob's literal pattern prefix, each
after following symlinks. A recursive Bash grep is refused Tier 2 when its
root holds a secret-named file (it reads hidden and ignored files).
"""

import os

import pytest

from phlegyas import agy_guard
from phlegyas.tier2_safe import SafeOperationDetector, names_secret


@pytest.fixture
def ssh_dir(tmp_path):
    d = tmp_path / "home" / ".ssh"
    d.mkdir(parents=True)
    (d / "config").write_text("Host x\n")
    (d / "my_custom_key").write_text("k\n")
    return d


@pytest.fixture
def gh_dir(tmp_path):
    d = tmp_path / "home" / ".config" / "gh"
    d.mkdir(parents=True)
    (d / "hosts.yml").write_text("x\n")
    return d


@pytest.fixture
def plain(tmp_path):
    d = tmp_path / "work"
    (d / "src").mkdir(parents=True)
    (d / "src" / "a.py").write_text("x = 1\n")
    return d


class TestRelativePathInSecretCwd:
    @pytest.mark.parametrize("name", ["config", "my_custom_key", "./config"])
    def test_relative_read_in_ssh_cwd(self, ssh_dir, name):
        det = SafeOperationDetector(project_root=str(ssh_dir))
        assert det.is_safe("Read", {"file_path": name})[0] is False

    def test_relative_read_in_gh_cwd(self, gh_dir):
        det = SafeOperationDetector(project_root=str(gh_dir))
        assert det.is_safe("Read", {"file_path": "hosts.yml"})[0] is False

    def test_relative_grep_path_in_ssh_cwd(self, ssh_dir):
        det = SafeOperationDetector(project_root=str(ssh_dir))
        assert det.is_safe("Grep", {"pattern": "Host", "path": "."})[0] is False

    def test_relative_read_in_plain_cwd_still_approved(self, plain):
        det = SafeOperationDetector(project_root=str(plain))
        assert det.is_safe("Read", {"file_path": "src/a.py"})[0] is True


class TestMissingPathMeansCwd:
    def test_grep_without_path_in_ssh_cwd(self, ssh_dir):
        det = SafeOperationDetector(project_root=str(ssh_dir))
        assert det.is_safe("Grep", {"pattern": "PRIVATE"})[0] is False

    def test_glob_star_in_ssh_cwd(self, ssh_dir):
        det = SafeOperationDetector(project_root=str(ssh_dir))
        assert det.is_safe("Glob", {"pattern": "*"})[0] is False

    def test_grep_without_path_in_plain_cwd_still_approved(self, plain):
        det = SafeOperationDetector(project_root=str(plain))
        assert det.is_safe("Grep", {"pattern": "x"})[0] is True

    @pytest.mark.parametrize(
        "tool,data",
        [("WebSearch", {"query": "rust"}), ("ToolSearch", {"query": "select:Read"})],
    )
    def test_non_path_tools_unaffected_by_secret_cwd(self, ssh_dir, tool, data):
        det = SafeOperationDetector(project_root=str(ssh_dir))
        assert det.is_safe(tool, data)[0] is True


class TestListsAndSymlinks:
    def test_paths_list_with_symlink_to_secret(self, plain, ssh_dir):
        (plain / "link").symlink_to(ssh_dir)
        det = SafeOperationDetector(project_root=str(plain))
        assert det.is_safe("Grep", {"pattern": "x", "paths": ["src", "link"]})[0] is False

    def test_paths_list_plain_still_approved(self, plain):
        det = SafeOperationDetector(project_root=str(plain))
        assert det.is_safe("Grep", {"pattern": "x", "paths": ["src"]})[0] is True

    def test_relative_symlink_read_to_key(self, plain, ssh_dir):
        (plain / "alias.txt").symlink_to(ssh_dir / "my_custom_key")
        det = SafeOperationDetector(project_root=str(plain))
        assert det.is_safe("Read", {"file_path": "alias.txt"})[0] is False


class TestGlobPattern:
    def test_glob_pattern_through_symlinked_dir(self, plain, ssh_dir):
        (plain / "alias").symlink_to(ssh_dir)
        det = SafeOperationDetector(project_root=str(plain))
        assert det.is_safe("Glob", {"pattern": "alias/*"})[0] is False

    def test_glob_pattern_anchored_at_path(self, plain, ssh_dir):
        (plain / "alias").symlink_to(ssh_dir)
        det = SafeOperationDetector(project_root=str(ssh_dir.parent))
        data = {"pattern": "alias/*", "path": str(plain)}
        assert det.is_safe("Glob", data)[0] is False

    def test_glob_pattern_naming_ssh(self, plain):
        det = SafeOperationDetector(project_root=str(plain))
        assert det.is_safe("Glob", {"pattern": "**/.ssh/*"})[0] is False

    def test_glob_python_files_still_approved(self, plain):
        det = SafeOperationDetector(project_root=str(plain))
        assert det.is_safe("Glob", {"pattern": "src/**/*.py"})[0] is True


class TestSharedHelper:
    def test_names_secret_follows_symlinks(self, plain, ssh_dir):
        (plain / "alias.txt").symlink_to(ssh_dir / "config")
        assert names_secret("Read", {"file_path": str(plain / "alias.txt")}, str(plain))

    def test_agy_uses_resolved_check(self, plain, ssh_dir, monkeypatch):
        (plain / "alias.txt").symlink_to(ssh_dir / "config")
        monkeypatch.chdir(plain)
        assert agy_guard._names_secret("Read", {"file_path": "alias.txt"}) is True

    def test_agy_relative_path_joins_payload_cwd(self, ssh_dir):
        assert agy_guard._names_secret("Read", {"file_path": "config"}, str(ssh_dir)) is True

    def test_agy_decide_force_asks_relative_secret(self, ssh_dir):
        import json

        raw = json.dumps(
            {
                "toolCall": {"name": "read_file", "args": {"Path": "my_custom_key"}},
                "hookEventName": "PreToolUse",
                "cwd": str(ssh_dir),
            }
        )
        assert agy_guard.decide(raw, {}, None)["decision"] == agy_guard.FORCE_ASK


class TestRecursiveBashGrep:
    def _repo(self, root):
        (root / ".git").mkdir(parents=True)
        (root / ".git" / "HEAD").write_text("ref: refs/heads/main\n")
        (root / "src").mkdir()
        (root / "src" / "a.py").write_text("x\n")
        return root

    def test_grep_r_over_root_holding_env(self, tmp_path):
        repo = self._repo(tmp_path / "proj")
        (repo / ".env").write_text("K=1\n")
        det = SafeOperationDetector(project_root=str(repo))
        assert det.is_safe("Bash", {"command": "grep -rn K ."})[0] is False
        assert det.is_safe("Bash", {"command": "grep -rn K"})[0] is False

    def test_grep_r_over_nested_key(self, tmp_path):
        repo = self._repo(tmp_path / "proj")
        (repo / "src" / "deep").mkdir()
        (repo / "src" / "deep" / "id_rsa").write_text("k\n")
        det = SafeOperationDetector(project_root=str(repo))
        assert det.is_safe("Bash", {"command": "grep -r K src"})[0] is False

    def test_grep_r_over_clean_subtree_still_approved(self, tmp_path):
        repo = self._repo(tmp_path / "proj")
        (repo / ".env").write_text("K=1\n")
        det = SafeOperationDetector(project_root=str(repo))
        assert det.is_safe("Bash", {"command": "grep -rn x src"})[0] is True

    def test_grep_r_clean_repo_still_approved(self, tmp_path):
        repo = self._repo(tmp_path / "proj")
        det = SafeOperationDetector(project_root=str(repo))
        assert det.is_safe("Bash", {"command": "grep -rn x ."})[0] is True

    def test_grep_r_fails_closed_past_cap(self, tmp_path, monkeypatch):
        from phlegyas import tier2_safe

        repo = self._repo(tmp_path / "proj")
        for i in range(5):
            (repo / "src" / f"f{i}.py").write_text("x\n")
        monkeypatch.setattr(tier2_safe, "_WALK_CAP", 3)
        det = SafeOperationDetector(project_root=str(repo))
        assert det.is_safe("Bash", {"command": "grep -rn x src"})[0] is False


class TestNestedWorktreeWalk:
    def test_worktree_inside_non_repo_worktree_dir(self, tmp_path):
        from phlegyas.tier2_safe import _project_dir

        repo = tmp_path / "Repos" / "r"
        (repo / ".git").mkdir(parents=True)
        (repo / ".git" / "HEAD").write_text("ref: refs/heads/main\n")
        w2 = repo / ".claude" / "worktrees" / "not_a_repo" / ".claude" / "worktrees" / "w2"
        w2.mkdir(parents=True)
        (w2 / ".git").write_text("gitdir: /x\n")
        assert _project_dir(os.path.realpath(w2)) is None

    def test_worktree_inside_real_worktree_ok(self, tmp_path):
        from phlegyas.tier2_safe import _project_dir

        repo = tmp_path / "Repos" / "r"
        (repo / ".git").mkdir(parents=True)
        (repo / ".git" / "HEAD").write_text("ref: refs/heads/main\n")
        w1 = repo / ".claude" / "worktrees" / "w1"
        w1.mkdir(parents=True)
        (w1 / ".git").write_text("gitdir: /x\n")
        w2 = w1 / ".claude" / "worktrees" / "w2"
        w2.mkdir(parents=True)
        (w2 / ".git").write_text("gitdir: /y\n")
        assert _project_dir(os.path.realpath(w2)) == os.path.realpath(w2)
