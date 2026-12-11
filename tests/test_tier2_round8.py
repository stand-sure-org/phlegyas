"""Round 8 (gemini) on the file-tool checks: Grep vs ripgrep's real rules,
agy Bash fallbacks, Glob braces / last components / `**`, glob regex errors."""

import json
import subprocess

import pytest

from phlegyas import agy_guard
from phlegyas.tier2_safe import SafeOperationDetector


@pytest.fixture
def ssh_dir(tmp_path):
    d = tmp_path / "home" / ".ssh"
    d.mkdir(parents=True)
    (d / "config").write_text("Host x\n")
    (d / "id_rsa").write_text("k\n")
    return d


@pytest.fixture
def repo(tmp_path, ssh_dir):
    r = tmp_path / "repo"
    (r / "src").mkdir(parents=True)
    (r / "src" / "a.py").write_text("x\n")
    subprocess.run(["git", "init", "-q", str(r)], check=True)
    (r / "link_ssh").symlink_to(ssh_dir)
    (r / "alias.txt").symlink_to(ssh_dir / "id_rsa")
    return r


def det(root):
    return SafeOperationDetector(project_root=str(root))


class TestGrepGlobOverridesIgnores:
    """ripgrep 16: any -g glob overrides hidden and gitignore rules."""

    @pytest.mark.parametrize("glob", [".en?", ".e*", "*", "*.env", ".env"])
    def test_glob_matching_hidden_env(self, repo, glob):
        (repo / ".gitignore").write_text(".env\n")
        (repo / ".env").write_text("S=1\n")
        assert det(repo).is_safe("Grep", {"pattern": "S", "glob": glob})[0] is False

    @pytest.mark.parametrize("glob", ["*.py", "*.{py,md}", "**/*.py"])
    def test_glob_not_matching_secret_ok(self, repo, glob):
        (repo / ".env").write_text("S=1\n")
        assert det(repo).is_safe("Grep", {"pattern": "S", "glob": glob})[0] is True

    def test_include_key_same(self, repo):
        (repo / ".env").write_text("S=1\n")
        assert det(repo).is_safe("Grep", {"pattern": "S", "include": ".en?"})[0] is False

    def test_negated_glob_counts_everything(self, repo):
        (repo / ".env").write_text("S=1\n")
        assert det(repo).is_safe("Grep", {"pattern": "S", "glob": "!*.py"})[0] is False


class TestGrepIgnoreTrust:
    def test_repo_local_excludes_file_not_trusted(self, repo):
        (repo / "secrets.json").write_text("{}")
        ex = repo / "my-excludes"
        ex.write_text("secrets.json\n")
        subprocess.run(["git", "-C", str(repo), "config", "core.excludesFile", str(ex)], check=True)
        assert det(repo).is_safe("Grep", {"pattern": "S"})[0] is False

    @pytest.mark.parametrize("name", [".rgignore", ".ignore"])
    def test_rg_ignore_file_disables_skip(self, repo, name):
        (repo / ".gitignore").write_text("secrets.json\n")
        (repo / name).write_text("!secrets.json\n")
        (repo / "secrets.json").write_text("{}")
        assert det(repo).is_safe("Grep", {"pattern": "S"})[0] is False

    def test_rg_ignore_file_above_root_disables_skip(self, repo):
        (repo / ".gitignore").write_text("secrets.json\n")
        (repo / ".ignore").write_text("!secrets.json\n")
        (repo / "src" / "secrets.json").write_text("{}")
        data = {"pattern": "S", "path": str(repo / "src")}
        assert det(repo).is_safe("Grep", data)[0] is False

    def test_gitignored_secret_still_ok(self, repo):
        (repo / ".gitignore").write_text("secrets.json\n")
        (repo / "secrets.json").write_text("{}")
        assert det(repo).is_safe("Grep", {"pattern": "S"})[0] is True

    def test_jetbrains_text_search_reads_ignored(self, repo):
        (repo / ".gitignore").write_text(".env\n")
        (repo / ".env").write_text("S=1\n")
        data = {"searchText": "S", "directoryToSearch": str(repo)}
        assert det(repo).is_safe("mcp__jetbrains__search_in_files_by_text", data)[0] is False


def decide(command, cwd):
    raw = json.dumps(
        {
            "toolCall": {"name": "run_command", "args": {"CommandLine": command}},
            "hookEventName": "PreToolUse",
            "cwd": str(cwd),
        }
    )
    return agy_guard.decide(raw, {}, None)["decision"]


class TestAgyBashFallbacks:
    def test_unparseable_in_secret_cwd(self, ssh_dir):
        assert decide("cat config;", ssh_dir) == agy_guard.FORCE_ASK

    @pytest.mark.parametrize(
        "command", ["cat alias.txt;", "cat alias.txt && true", "cat alias*", "cat < alias.txt"]
    )
    def test_unparseable_symlink(self, repo, command):
        assert decide(command, repo) == agy_guard.FORCE_ASK

    @pytest.mark.parametrize(
        "command",
        ["grep --file=alias.txt x", "kubectl config view -o=go-template-file=alias.txt"],
    )
    def test_flag_value_paths(self, repo, command):
        assert decide(command, repo) == agy_guard.FORCE_ASK

    def test_plain_unparseable_still_asks(self, repo):
        assert decide("cat src/a.py; ls src", repo) == agy_guard.ASK


class TestGlobLastComponentAndBraces:
    @pytest.mark.parametrize(
        "pattern", ["{alias.txt,other}", "{link_ssh,other}", "alias*", "alias.tx?", "link_ss?"]
    )
    def test_last_component_reaches_secret(self, repo, pattern):
        assert det(repo).is_safe("Glob", {"pattern": pattern})[0] is False

    def test_hidden_secret_dir_by_wildcard(self, repo, ssh_dir):
        data = {"pattern": ".ss?", "path": str(ssh_dir.parent)}
        assert det(repo).is_safe("Glob", data)[0] is False

    def test_double_star_through_nested_symlink(self, repo, ssh_dir):
        (repo / "sub").mkdir()
        (repo / "sub" / "link_ssh").symlink_to(ssh_dir)
        assert det(repo).is_safe("Glob", {"pattern": "sub/**/config"})[0] is False

    @pytest.mark.parametrize("pattern", ["*.{py,md}", "src/*.{py,md}", "**/*.py", "*", "src/*"])
    def test_ordinary_ok(self, tmp_path, pattern):
        r = tmp_path / "clean"
        (r / "src").mkdir(parents=True)
        (r / "src" / "a.py").write_text("x\n")
        (r / ".env").write_text("S=1\n")  # a name in a listing is not its contents
        assert det(r).is_safe("Glob", {"pattern": pattern})[0] is True

    def test_nested_brace_refused(self, repo):
        assert det(repo).is_safe("Glob", {"pattern": "{a,{b,c}}/*"})[0] is False


class TestGlobRegexErrors:
    @pytest.mark.parametrize("pattern", ["[z-a]/*", "[!]]/*", "[]/*", "[!/*"])
    def test_no_exception(self, repo, pattern):
        det(repo).is_safe("Glob", {"pattern": pattern})  # must not raise

    def test_bracket_close_first_matches(self, repo):
        (repo / "]x").mkdir()
        (repo / "]x" / "link").symlink_to(repo / "link_ssh")
        assert det(repo).is_safe("Glob", {"pattern": "[]]x/*"})[0] is False
