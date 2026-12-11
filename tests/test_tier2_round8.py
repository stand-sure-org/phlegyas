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


# ---- round 9 (gemini) ------------------------------------------------------


class TestRound9GrepFilters:
    @pytest.mark.parametrize(
        "data",
        [
            {"glob": "*.py .en?"},
            {"glob": "*.py", "include": ".en?"},
            {"glob": "*.py\t*.env"},
            {"glob": "src/*.py"},
            {"glob": "*.py,.env"},
        ],
    )
    def test_filter_shapes_that_could_read_env(self, repo, data):
        (repo / ".env").write_text("S=1\n")
        assert det(repo).is_safe("Grep", {"pattern": "S", **data})[0] is False

    @pytest.mark.parametrize("glob", ["*.py *.md", "*.{ts,tsx}", "**/*.py"])
    def test_simple_filters_ok(self, repo, glob):
        (repo / ".env").write_text("S=1\n")
        assert det(repo).is_safe("Grep", {"pattern": "S", "glob": glob})[0] is True


class TestRound9Negations:
    @pytest.mark.parametrize("name", [".rgignore", ".gitignore", ".ignore"])
    def test_negation_unhides_env(self, repo, name):
        (repo / name).write_text("!.env\n")
        (repo / ".env").write_text("S=1\n")
        assert det(repo).is_safe("Grep", {"pattern": "S"})[0] is False

    def test_negation_in_info_exclude(self, repo):
        (repo / ".git" / "info").mkdir(exist_ok=True)
        (repo / ".git" / "info" / "exclude").write_text("!.env\n")
        (repo / ".env").write_text("S=1\n")
        assert det(repo).is_safe("Grep", {"pattern": "S"})[0] is False

    def test_nested_gitignore_negation(self, repo):
        (repo / "src" / ".gitignore").write_text("!.env\n")
        (repo / "src" / ".env").write_text("S=1\n")
        assert det(repo).is_safe("Grep", {"pattern": "S"})[0] is False

    def test_plain_hidden_env_still_ok(self, repo):
        (repo / ".gitignore").write_text("*.log\n")
        (repo / ".env").write_text("S=1\n")
        assert det(repo).is_safe("Grep", {"pattern": "S"})[0] is True


class TestRound9AgyFallback:
    @pytest.mark.parametrize(
        "command",
        [
            "cat {alias.txt,other}",
            "cat 'a'lias.txt;",
            'cat "a"lias.txt && true',
            "cat {alias,x}.txt;",
            "cat {x,{alias.txt,y}}",
        ],
    )
    def test_braces_and_quotes(self, repo, command):
        assert decide(command, repo) == agy_guard.FORCE_ASK

    def test_glob_cap_fails_closed(self, tmp_path, ssh_dir, monkeypatch):
        from phlegyas import tier2_safe

        many = tmp_path / "many"
        many.mkdir()
        for i in range(10):
            (many / f"f{i}.txt").write_text("x")
        monkeypatch.setattr(tier2_safe, "_BASH_GLOB_CAP", 3)
        assert decide("cat *", many) == agy_guard.FORCE_ASK

    def test_small_glob_still_asks(self, tmp_path):
        d = tmp_path / "few"
        d.mkdir()
        (d / "a.txt").write_text("x")
        assert decide("cat *", d) == agy_guard.ASK


@pytest.fixture
def clean(tmp_path):
    r = tmp_path / "work" / "clean"
    (r / "src").mkdir(parents=True)
    (r / "src" / "a.py").write_text("x\n")
    return r


class TestRound9GlobDotDotAndExtra:
    def test_dotdot_after_double_star(self, clean, ssh_dir):
        (clean.parent / "outer_alias.txt").symlink_to(ssh_dir / "id_rsa")
        assert det(clean).is_safe("Glob", {"pattern": "**/../outer_alias.txt"})[0] is False

    @pytest.mark.parametrize("pattern", ["../*", "src/../*", "*/../x", "**/.."])
    def test_any_dotdot_refused(self, clean, pattern):
        assert det(clean).is_safe("Glob", {"pattern": pattern})[0] is False

    def test_clean_double_star_ok(self, clean):
        assert det(clean).is_safe("Glob", {"pattern": "**/*.py"})[0] is True

    def test_double_star_honours_user_sensitive(self, clean, tmp_path):
        from phlegyas.tier2_safe import names_secret

        vault = tmp_path / "corp_vault.db"
        vault.write_text("v")
        (clean / "sub").mkdir()
        (clean / "sub" / "v.txt").symlink_to(vault)
        extra = ["corp_vault.db"]
        assert names_secret("Glob", {"pattern": "**/v.txt"}, str(clean), extra) is True


def test_parent_repo_negation_does_not_reach_nested_repo(tmp_path):
    """Measured with rg 16: rules stop at the enclosing repository."""
    outer = tmp_path / "outer"
    inner = outer / "inner"
    inner.mkdir(parents=True)
    subprocess.run(["git", "init", "-q", str(outer)], check=True)
    subprocess.run(["git", "init", "-q", str(inner)], check=True)
    (outer / ".gitignore").write_text("!.env\n")
    (inner / ".env").write_text("S=1\n")
    assert det(inner).is_safe("Grep", {"pattern": "S"})[0] is True


def test_parent_negation_in_same_repo_counts(tmp_path):
    outer = tmp_path / "o2"
    sub = outer / "sub"
    sub.mkdir(parents=True)
    subprocess.run(["git", "init", "-q", str(outer)], check=True)
    (outer / ".gitignore").write_text("!.env\n")
    (sub / ".env").write_text("S=1\n")
    assert det(outer).is_safe("Grep", {"pattern": "S", "path": str(sub)})[0] is False


@pytest.mark.parametrize(
    "command",
    [
        """tool prom '{__name__=~".*load.*"}' --range 15m""",
        """python3 -c 'd = {k: v for k, v in x.items()}; print(f"{a}")'""",
    ],
)
def test_agy_unbalanced_braces_in_code_still_ask(repo, command):
    assert decide(command, repo) == agy_guard.ASK


# ---- round 10 (gemini) -----------------------------------------------------


def test_grep_type_param_counts_everything(repo):
    (repo / ".env").write_text("S=1\n")
    assert det(repo).is_safe("Grep", {"pattern": "S", "type": "sh"})[0] is False


def test_nested_repo_info_exclude_negation(repo):
    sub = repo / "subrepo"
    sub.mkdir()
    subprocess.run(["git", "init", "-q", str(sub)], check=True)
    (sub / ".git" / "info").mkdir(exist_ok=True)
    (sub / ".git" / "info" / "exclude").write_text("!.env\n")
    (sub / ".env").write_text("S=1\n")
    assert det(repo).is_safe("Grep", {"pattern": "S"})[0] is False


def test_worktree_git_file_is_not_a_negation(tmp_path):
    main = tmp_path / "main"
    main.mkdir()
    subprocess.run(["git", "init", "-q", str(main)], check=True)
    wt = main / ".claude" / "worktrees" / "w1"
    wt.mkdir(parents=True)
    gitdir = main / ".git" / "worktrees" / "w1"
    gitdir.mkdir(parents=True)
    (gitdir / "HEAD").write_text("ref: refs/heads/w1\n")
    (gitdir / "commondir").write_text("../..\n")
    (wt / ".git").write_text(f"gitdir: {gitdir}\n")
    (wt / ".gitignore").write_text(".env\n")
    (wt / ".env").write_text("S=1\n")
    assert det(wt).is_safe("Grep", {"pattern": "S"})[0] is True
    (main / ".git" / "info").mkdir(exist_ok=True)
    (main / ".git" / "info" / "exclude").write_text("!.env\n")
    assert det(wt).is_safe("Grep", {"pattern": "S"})[0] is False


@pytest.mark.parametrize(
    "command",
    [
        "cat sub/{x,{only.txt,y}}",
        "cat a{li,{as,xx}}.txt",
        "cd sub; cat only.txt",
        "cd sub && cat only.txt && true",
        "cat **/deep.txt",
        "grep -falias.txt x",
    ],
)
def test_round10_agy_fallbacks(repo, ssh_dir, command):
    (repo / "sub").mkdir()
    (repo / "sub" / "only.txt").symlink_to(ssh_dir / "id_rsa")
    (repo / "a" / "b").mkdir(parents=True)
    (repo / "a" / "b" / "deep.txt").symlink_to(ssh_dir / "id_rsa")
    assert decide(command, repo) == agy_guard.FORCE_ASK
