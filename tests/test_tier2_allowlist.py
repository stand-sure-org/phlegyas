"""Tier 2 Bash is allow-only: parsed argv, listed heads, flags and positionals.

See .specify/features/tier2-allowlist/DESIGN.md. Every command in NOT_SAFE was
auto-approved by 0.6.2 (or is a close spelling of one that was); each must now
go to the next layer. SAFE is the common traffic that must keep its Tier 2 yes.
"""

import os

import pytest

from phlegyas.tier2_safe import SafeOperationDetector

NOT_SAFE = [
    # Writers hidden in sort/uniq
    'echo "gitdir: /x" | sort -o /p/.git',
    "sort --output=/p/.git a.txt",
    "sort --compress-program=/bin/sh a.txt",
    "sort -T /x a.txt",
    "echo hi | uniq - /p/.git",
    "uniq a.txt b.txt",
    # git --output, split by quoting or abbreviated
    'git log -n 1 --""output=/p/.git --format=x',
    'git show -s --""output=/p/.git',
    "git diff --out\\put=/p/x",
    "git diff --out=/p/x",
    "git diff --output=/p/x",
    "git log --ext-diff",
    # git global options and exec-capable flags
    "git -c core.pager=x log",
    "git -C /x status",
    "git --exec-path=/x status",
    "git fetch --upload-pack=x origin",
    "git fetch -u x origin",
    "git branch newbranch",
    "git commit -m x",
    "git stash pop",
    "git stash",
    # mkdir/touch .git, however spelled
    "mkdir /x/.g''it",
    'mkdir /x/.g""it',
    "mkdir /x/\\.git",
    "touch /x/.g\\it",
    "mkdir /x/{.git,a}",
    "mkdir /x/.GIT",
    "touch /x/.git",
    # Environment dumps
    "jq -n env",
    "jq -n '$ENV'",
    "jq -n 'env.HOME'",
    "export --",
    'export -""p',
    "export -p",
    # gh api that writes
    "gh api repos/o/r/issues -f title=x",
    "gh api repos/o/r/issues --raw-field title=x",
    "gh api -XDELETE repos/o/r",
    "gh api --method=DELETE repos/o/r",
    "gh api --input body.json repos/o/r/issues",
    "gh pr view 1 --web",
    # Writers and runners in other heads
    "vt bash",
    "tree -o /x/out",
    "file -C -m /x/magic",
    "say -o /x/out.aiff hi",
    "pytest --basetemp=/x",
    "kubectl config view --raw",
    "kubectl get pods --kubeconfig=/x",
    # Dropped heads
    "npm install left-pad",
    "pip install x",
    # Head shape: assignments, paths, wrappers
    "GIT_PAGER=x git log",
    "PAGER=x git log",
    "/usr/bin/git status",
    "./git status",
    "env git status",
    "timeout 5 git status",
    # Expansion and globs
    "ls *.py",
    "grep foo src/*.py",
    "cat $HOME/x",
    'cat "$HOME/x"',
    "cat ~/x{a,b}",
    # Operators
    "cd x; ls",
    "git status || ls",
    "git status && cd x && ls",
    "ls > out.txt",
    "cat < in.txt",
    "ls `pwd`",
    "ls $(pwd)",
    # Unknown flags fall through
    "grep -f patterns.txt x",
    "head -f x",
    "cat -v x",
    "sed -n 1p x -i",
    "sed -i 1d x",
]

SAFE = [
    "grep -rn foo src",
    "grep -n -E 'a|b' x.py",
    "grep -A3 foo x.py",
    "grep -rn --include='*.py' foo .",
    "grep -rln foo .",
    "grep -e -x x.py",
    "head -30 x.py",
    "head -n 5 x.py",
    "tail -n 5 x.py",
    "tail -3 x.py",
    "sed -n '1,20p' x.py",
    "sed -n 5p x.py",
    "cat README.md",
    "cat -n README.md",
    "wc -l a.py b.py",
    "cut -c1-300 x.txt",
    "sort -u x.txt",
    "sort -k2 -n x.txt",
    "uniq -c x.txt",
    "ls",
    "ls -la",
    "ls -la src",
    "echo ---",
    "echo 'hello world'",
    "pwd",
    "git status",
    "git status --short",
    "git status -sb",
    "git log --oneline -5",
    "git log --oneline -n 3 main",
    "git log --format=%H -1",
    "git diff --stat",
    "git diff --cached -- x.py",
    "git show --stat HEAD",
    "git add -A",
    "git add -- x.py",
    "git fetch -q",
    "git fetch --prune origin",
    "git branch -a",
    "git stash list",
    "git checkout -b feat/x",
    "gh pr view 42 --json state,mergedAt",
    "gh pr view 42 --json state -q .state",
    "gh pr checks 42",
    "gh pr list --state merged --limit 5",
    "gh run list --limit 3",
    "gh api repos/o/r/pulls --jq '.[].number'",
    "jq -r .a x.json",
    "say done",
    "vt title 'phlegyas: work'",
    "curl -s https://example.com",
    "mkdir -p /tmp/x/y",
    "touch /tmp/x.txt",
    "pytest -q tests/test_x.py",
    "pytest -x -k name",
    "python -m pytest -q",
    "ruff check phlegyas/",
    "kubectl get pods -n x",
    "kubectl logs deploy/x --tail 50",
    "openclaw update",
    "sleep 2",
    "date",
    "which git",
    "printenv HOME",
    "open https://example.com",
    "git status 2>&1",
    "ls 2>/dev/null",
    "grep foo x.py | head -5",
    "git log --oneline | head -3",
    "cd src && grep -n x y.py",
    "source .venv/bin/activate && pytest -q",
]


def _repo(path):
    (path / ".git").mkdir()
    (path / ".git" / "HEAD").write_text("ref: refs/heads/main\n")
    return path


@pytest.fixture
def detector(tmp_path):
    return SafeOperationDetector(project_root=str(_repo(tmp_path)))


@pytest.mark.parametrize("command", NOT_SAFE)
def test_not_safe(detector, command):
    assert detector.is_safe("Bash", {"command": command}) == (False, None)


@pytest.mark.parametrize("command", SAFE)
def test_safe(detector, command):
    ok, category = detector.is_safe("Bash", {"command": command})
    assert ok is True, command
    assert category


# Path facts: reads follow symlinks and the effective cwd.


@pytest.fixture
def secret_tree(tmp_path):
    ssh = tmp_path / "home" / ".ssh"
    ssh.mkdir(parents=True)
    (ssh / "config").write_text("Host x\n")
    project = tmp_path / "proj"
    project.mkdir()
    (project / "alias.txt").symlink_to(ssh / "config")
    (project / "link_ssh").symlink_to(ssh)
    (project / "plain.txt").write_text("ok\n")
    return project, ssh


@pytest.mark.parametrize(
    "command",
    [
        "cat alias.txt",
        "cat link_ssh/config",
        "head -5 alias.txt",
        "grep Host alias.txt",
        "sed -n 1p alias.txt",
        "cd link_ssh && cat config",
        "cd link_ssh && ls",
        "cd link_ssh && grep -rn Host",
    ],
)
def test_reads_through_symlinks_to_secrets_are_not_safe(secret_tree, command):
    project, _ = secret_tree
    detector = SafeOperationDetector(project_root=str(project))
    assert detector.is_safe("Bash", {"command": command}) == (False, None)


def test_reads_in_a_secret_cwd_are_not_safe(secret_tree):
    _, ssh = secret_tree
    detector = SafeOperationDetector(project_root=str(ssh))
    for command in ("cat config", "ls", "grep -rn Host", "head config"):
        assert detector.is_safe("Bash", {"command": command}) == (False, None), command


def test_plain_reads_next_to_a_symlink_stay_safe(secret_tree):
    project, _ = secret_tree
    detector = SafeOperationDetector(project_root=str(project))
    assert detector.is_safe("Bash", {"command": "cat plain.txt"})[0] is True


@pytest.mark.skipif(not hasattr(os, "symlink"), reason="needs symlinks")
def test_grep_pattern_is_not_resolved_as_a_path(secret_tree):
    # The first grep positional is a pattern: a file of that name is irrelevant.
    project, _ = secret_tree
    detector = SafeOperationDetector(project_root=str(project))
    assert detector.is_safe("Bash", {"command": "grep alias.txt plain.txt"})[0] is True


# Approved by 0.6.2, now judged (maintainer decision 2026-12-10, DESIGN §3).
FORMER_TIER2 = [
    "git commit -m 'test'",
    "git commit -m \"$(cat <<'EOF'\nfix: a thing\nEOF\n)\"",
    "git stash",
    "npm install",
    "npm install lodash",
    "yarn add react",
    "pip install requests",
    "dotnet restore",
    "yarn test",
    "yarn build",
    "cargo build --release",
    "go build ./cmd/app",
    "export PATH=/usr/local/bin:$PATH",
    "[ -d /tmp ]",
    'sed -n "20,$p" a.txt b.txt',
]


@pytest.mark.parametrize("command", FORMER_TIER2)
def test_former_tier2_commands_go_to_the_judge(detector, command):
    assert detector.is_safe("Bash", {"command": command}) == (False, None)


@pytest.mark.parametrize(
    "command",
    [
        # 0.6.2 refused these only because it didn't parse quotes: the quoted
        # `|` and `>` are grep data, not operators. The one intended widening.
        'grep -n "a\\|b" x.py',
        'grep -n "def f() -> bool:" x.py',
        "git stash list --format='%gd %H %gs'",
        "gh run list --workflow release.yml --limit 2 --json status",
    ],
)
def test_quoted_operators_are_data(detector, command):
    assert detector.is_safe("Bash", {"command": command})[0] is True


# --- advisor review of the first cut ----------------------------------------


@pytest.mark.parametrize("ch", ["\x0b", "\x0c", "\x1c", "\x1f", "\xa0", "\u2028", "\u3000"])
def test_unusual_whitespace_is_refused_without_hanging(ch):
    from phlegyas.argv import parse

    assert parse(f"ls{ch}x") is None


@pytest.mark.parametrize(
    "command",
    [
        "grep -rn oauth_token ~/.config",
        "grep -rn PRIVATE ~",
        "grep -R foo .",
        "diff -r /tmp/empty ~",
        "git diff /dev/null ~/notes.txt",
        "jq -n 'import \"x\" as y; 1'",
        "jq -n 'include \"x\"; 1'",
    ],
)
def test_reads_that_reach_outside_the_project_are_not_safe(detector, command):
    assert detector.is_safe("Bash", {"command": command}) == (False, None)


def test_git_diff_of_a_symlinked_secret_is_not_safe(secret_tree):
    project, _ = secret_tree
    detector = SafeOperationDetector(project_root=str(_repo(project)))
    for command in ("git diff /dev/null link_ssh/config", "git diff -- alias.txt plain.txt"):
        assert detector.is_safe("Bash", {"command": command}) == (False, None), command


def test_git_diff_revisions_stay_safe(detector):
    assert detector.is_safe("Bash", {"command": "git diff main..HEAD"})[0] is True
    assert detector.is_safe("Bash", {"command": "git log --oneline origin/main"})[0] is True


def test_recursive_grep_in_the_project_stays_safe(detector):
    assert detector.is_safe("Bash", {"command": "grep -rn foo ."})[0] is True
    assert detector.is_safe("Bash", {"command": "grep -rn foo"})[0] is True


def test_project_code_runs_only_in_the_project(tmp_path):
    outside = tmp_path / "not_a_repo"
    outside.mkdir()
    detector = SafeOperationDetector(project_root=str(outside))
    # Outside any project (and outside /tmp), test/lint/build go to the judge.
    if str(outside.resolve()).startswith(os.path.realpath("/tmp")):
        pytest.skip("tmp_path is under /tmp, a confined base")
    for command in ("pytest -q", "npm test", "ruff check", "go test"):
        assert detector.is_safe("Bash", {"command": command}) == (False, None), command


# Restored after review (maintainer decision 2026-12-11): read-only lookups,
# Reminders/Calendar CLIs, and eslint/prettier as project code.
RESTORED = [
    "icalBuddy eventsToday",
    "icalBuddy -n -nc eventsToday+7",
    "remindctl list",
    "remindctl show --json",
    "remindctl add 'Check deploy' --list Work",
    "whereis node",
    "id",
    "id -un",
    "command -v python3",
    "command -V git",
    "eslint .",
    "eslint --fix src",
    "prettier --check .",
    "prettier --write src/a.ts",
]

RESTORED_NOT_SAFE = [
    "command -p ls",  # -p runs the command
    "command ls",  # runs ls, bypassing functions
    "command -v",  # nothing to look up
    "command -v -p ls",
    "id -P extra args too",
    "whereis",
    "eslint -o /etc/out.txt .",  # writes anywhere
    "eslint -c /tmp/evil.config.js .",  # config is code
    "eslint --rulesdir /tmp/rules .",
    "prettier --plugin /tmp/p.js --check .",
    "prettier --config /tmp/x.js --check .",
    "icalBuddy eventsToday; rm x",
]


@pytest.mark.parametrize("command", RESTORED)
def test_restored_commands_are_safe(detector, command):
    assert detector.is_safe("Bash", {"command": command})[0] is True


@pytest.mark.parametrize("command", RESTORED_NOT_SAFE)
def test_restored_heads_stay_narrow(detector, command):
    assert detector.is_safe("Bash", {"command": command}) == (False, None)


def test_eslint_and_prettier_run_only_in_the_project(tmp_path):
    outside = tmp_path / "not_a_repo"
    outside.mkdir()
    detector = SafeOperationDetector(project_root=str(outside))
    if str(outside.resolve()).startswith(os.path.realpath("/tmp")):
        pytest.skip("tmp_path is under /tmp, a confined base")
    for command in ("eslint .", "prettier --check ."):
        assert detector.is_safe("Bash", {"command": command}) == (False, None), command
