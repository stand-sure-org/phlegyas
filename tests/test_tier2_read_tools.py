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


# ---- round 7 (gemini) ------------------------------------------------------


@pytest.fixture
def repo7(tmp_path, ssh_dir):
    repo = tmp_path / "repo7"
    (repo / ".git").mkdir(parents=True)
    (repo / ".git" / "HEAD").write_text("ref: refs/heads/main\n")
    (repo / "src").mkdir()
    (repo / "src" / "a.py").write_text("x\n")
    (repo / "link_ssh").symlink_to(ssh_dir)
    (repo / "alias.txt").symlink_to(ssh_dir / "my_custom_key")
    return repo


class TestRound7NoCwdFailsClosed:
    def test_relative_read_without_cwd(self):
        assert names_secret("Read", {"file_path": "alias.txt"}, None) is True

    def test_grep_without_path_or_cwd(self):
        assert names_secret("Grep", {"pattern": "PRIVATE"}, None) is True

    def test_relative_entry_does_not_hide_absolute_symlink(self, repo7):
        data = {"paths": ["rel", str(repo7 / "alias.txt")]}
        assert names_secret("Read", data, None) is True

    def test_absolute_plain_read_without_cwd_ok(self, repo7):
        assert names_secret("Read", {"file_path": str(repo7 / "src" / "a.py")}, None) is False


class TestRound7JetBrainsKeys:
    @pytest.mark.parametrize(
        "tool,extra",
        [
            ("mcp__jetbrains__search_in_files_by_text", {"searchText": "PRIVATE"}),
            ("mcp__jetbrains__list_directory_tree", {}),
            ("mcp__jetbrains__find_files_by_glob", {"globPattern": "*"}),
            ("mcp__jetbrains__find_files_by_name_keyword", {"nameKeyword": "id"}),
        ],
    )
    @pytest.mark.parametrize("key", ["directoryPath", "directoryToSearch"])
    def test_directory_keys(self, repo7, ssh_dir, tool, extra, key):
        det = SafeOperationDetector(project_root=str(repo7))
        assert det.is_safe(tool, {key: str(ssh_dir), **extra})[0] is False

    def test_sub_directory_relative_path(self, repo7):
        det = SafeOperationDetector(project_root=str(repo7))
        data = {"subDirectoryRelativePath": "link_ssh", "globPattern": "*"}
        assert det.is_safe("mcp__jetbrains__find_files_by_glob", data)[0] is False

    def test_glob_pattern_through_symlink(self, repo7):
        det = SafeOperationDetector(project_root=str(repo7))
        data = {"globPattern": "link_ssh/*"}
        assert det.is_safe("mcp__jetbrains__find_files_by_glob", data)[0] is False

    def test_plain_jetbrains_glob_ok(self, repo7):
        det = SafeOperationDetector(project_root=str(repo7))
        data = {"globPattern": "src/**/*.py"}
        assert det.is_safe("mcp__jetbrains__find_files_by_glob", data)[0] is True


class TestRound7GlobEscapesAndWildcards:
    @pytest.mark.parametrize(
        "pattern", [r"link\_ssh/*", r"alias\.txt", ".ss?/*", ".ss[h]/*", "link_ss?/*", "link_s*/*"]
    )
    def test_glob_bypasses(self, repo7, ssh_dir, pattern):
        det = SafeOperationDetector(project_root=str(repo7))
        data = {
            "pattern": pattern,
            "path": str(ssh_dir.parent) if pattern.startswith(".ss") else str(repo7),
        }
        assert det.is_safe("Glob", data)[0] is False

    def test_brace_in_directory_component_refused(self, repo7):
        det = SafeOperationDetector(project_root=str(repo7))
        assert det.is_safe("Glob", {"pattern": "link_{ssh,x}/*"})[0] is False

    @pytest.mark.parametrize("pattern", ["src/*.py", "s?c/*.py", "*.md"])
    def test_ordinary_globs_ok(self, repo7, pattern):
        det = SafeOperationDetector(project_root=str(repo7))
        assert det.is_safe("Glob", {"pattern": pattern})[0] is True

    def test_double_star_refused_when_tree_links_to_secret(self, repo7):
        """Round 8: `**` may walk through link_ssh -> ~/.ssh."""
        det = SafeOperationDetector(project_root=str(repo7))
        assert det.is_safe("Glob", {"pattern": "**/*.py"})[0] is False


class TestRound7GrepToolWalk:
    def test_grep_tool_over_tree_with_key(self, repo7):
        (repo7 / "oauth_token.json").write_text("{}")
        det = SafeOperationDetector(project_root=str(repo7))
        assert det.is_safe("Grep", {"pattern": "PRIVATE"})[0] is False
        assert det.is_safe("Grep", {"pattern": "PRIVATE", "path": str(repo7)})[0] is False

    def test_grep_tool_over_clean_subtree_ok(self, repo7):
        (repo7 / ".env").write_text("K=1\n")
        det = SafeOperationDetector(project_root=str(repo7))
        assert det.is_safe("Grep", {"pattern": "x", "path": "src"})[0] is True

    def test_jetbrains_text_search_walks(self, repo7):
        (repo7 / "secrets.json").write_text("{}")
        det = SafeOperationDetector(project_root=str(repo7))
        data = {"searchText": "K", "directoryToSearch": str(repo7)}
        assert det.is_safe("mcp__jetbrains__search_in_files_by_text", data)[0] is False


class TestRound7AgyBash:
    def _decide(self, command, cwd):
        import json

        raw = json.dumps(
            {
                "toolCall": {"name": "run_command", "args": {"CommandLine": command}},
                "hookEventName": "PreToolUse",
                "cwd": str(cwd),
            }
        )
        return agy_guard.decide(raw, {}, None)["decision"]

    def test_cat_symlink_to_key(self, repo7):
        assert self._decide("cat alias.txt", repo7) == agy_guard.FORCE_ASK

    def test_cat_in_secret_cwd(self, ssh_dir):
        assert self._decide("cat config", ssh_dir) == agy_guard.FORCE_ASK

    def test_cd_symlink_then_cat(self, repo7):
        assert self._decide("cd link_ssh && cat config", repo7) == agy_guard.FORCE_ASK

    def test_plain_cat_asks(self, repo7):
        assert self._decide("cat src/a.py", repo7) == agy_guard.ASK


class TestRound7GrepSkipsWhatRipgrepSkips:
    """User decision 2026-12-11: content searches skip hidden and gitignored
    entries (ripgrep's defaults); Bash grep -r does not."""

    @pytest.fixture
    def git_repo(self, tmp_path):
        import subprocess

        repo = tmp_path / "gr"
        (repo / "src").mkdir(parents=True)
        (repo / "src" / "a.py").write_text("x\n")
        subprocess.run(["git", "init", "-q", str(repo)], check=True)
        return repo

    def test_ignored_env_and_venv_cert_ok(self, git_repo):
        (git_repo / ".gitignore").write_text(".env\nvenv/\n")
        (git_repo / ".env").write_text("K=1\n")
        (git_repo / "venv" / "lib").mkdir(parents=True)
        (git_repo / "venv" / "lib" / "cacert.pem").write_text("c\n")
        det = SafeOperationDetector(project_root=str(git_repo))
        assert det.is_safe("Grep", {"pattern": "K"})[0] is True

    def test_hidden_unignored_env_ok(self, git_repo):
        (git_repo / ".env").write_text("K=1\n")
        det = SafeOperationDetector(project_root=str(git_repo))
        assert det.is_safe("Grep", {"pattern": "K"})[0] is True

    def test_unignored_key_refused(self, git_repo):
        (git_repo / "src" / "id_rsa").write_text("k\n")
        det = SafeOperationDetector(project_root=str(git_repo))
        assert det.is_safe("Grep", {"pattern": "K"})[0] is False

    def test_ignored_key_ok(self, git_repo):
        (git_repo / ".gitignore").write_text("*.pem\n")
        (git_repo / "src" / "server.pem").write_text("k\n")
        det = SafeOperationDetector(project_root=str(git_repo))
        assert det.is_safe("Grep", {"pattern": "K"})[0] is True

    def test_outside_a_repo_key_refused(self, tmp_path):
        d = tmp_path / "plain"
        d.mkdir()
        (d / "id_rsa").write_text("k\n")
        det = SafeOperationDetector(project_root=str(tmp_path))
        assert det.is_safe("Grep", {"pattern": "K", "path": str(d)})[0] is False

    def test_bash_grep_r_still_sees_ignored_env(self, git_repo):
        (git_repo / ".gitignore").write_text(".env\n")
        (git_repo / ".env").write_text("K=1\n")
        det = SafeOperationDetector(project_root=str(git_repo))
        assert det.is_safe("Bash", {"command": "grep -rn K ."})[0] is False
