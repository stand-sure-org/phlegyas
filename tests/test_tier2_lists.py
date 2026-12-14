"""Tier 2 approves an `&&` / `;` list when every pipeline in it is approved (DESIGN §19).

`cd` and venv `source` stay leading prefixes: one after a pipeline would move
later stages somewhere the check never looked. `;` only without any prefix (a
failed `cd` before `;` leaves the next part in the old cwd). `||`, `&` and
newlines stay refused.
"""

import pytest

from phlegyas import argv
from phlegyas.tier2_safe import SafeOperationDetector, bash_reaches_secret

pytestmark = pytest.mark.unit


def _repo(path):
    (path / ".git").mkdir()
    (path / ".git" / "HEAD").write_text("ref: refs/heads/main\n")
    return path


@pytest.fixture
def detector(tmp_path):
    return SafeOperationDetector(project_root=str(_repo(tmp_path)))


SAFE_LISTS = [
    "git status && ls",
    "git status && git log --oneline -3",
    "git status -sb && git log --oneline -1 && git diff --stat",
    "cd src && git status && grep -n x y.py",
    "ls -la && cat README.md | head -5",
    "git log --oneline | head -3 && git status --short",
    "source .venv/bin/activate && pytest -q && ruff check phlegyas/",
    "git status 2>&1 && ls 2>/dev/null",
    # `;` without any cd/source prefix: every part runs, every part is safe.
    "git status; ls",
    "grep -n x y.py | head; git log --oneline -1",
    "git status; ls && git diff --stat",
]

NOT_SAFE_LISTS = [
    # Any unsafe part refuses the list.
    "git status && rm x",
    "ls && touch /etc/x",
    "git status && npm install left-pad",
    "cat README.md && ls > out.txt",
    "git status && git push",
    # cd/source only as leading prefixes.
    "git status && cd src && ls",
    "ls && cd /",
    "git status && source .venv/bin/activate && pytest -q",
    "git status && . .venv/bin/activate && pytest -q",
    "git status && pushd src && ls",
    # `;` after a cd/source prefix: a failed cd leaves the rest in the old cwd.
    "cd src; ls",
    "cd src && git status; ls",
    "source .venv/bin/activate && pytest -q; ls",
    "git status; cd src && ls",
    "git status; rm x",
    "git status;",
    "git status; ; ls",
    "; git status",
    # Other list operators stay refused.
    "git status || ls",
    "cd src || ls",
    "git status & ls",
    "git status\nls",
    # Empty parts.
    "git status && && ls",
    "git status &&",
    "&& git status",
]


@pytest.mark.parametrize("command", SAFE_LISTS)
def test_safe_lists(detector, command):
    ok, category = detector.is_safe("Bash", {"command": command})
    assert ok is True, command
    assert category


@pytest.mark.parametrize("command", NOT_SAFE_LISTS)
def test_not_safe_lists(detector, command):
    assert detector.is_safe("Bash", {"command": command}) == (False, None)


def test_parse_flattens_every_pipeline_in_order():
    parsed = argv.parse("cd src && git status && grep x y | head -2")
    assert parsed is not None
    assert parsed.cd_targets == ("src",)
    assert [s.argv for s in parsed.stages] == [
        ("git", "status"),
        ("grep", "x", "y"),
        ("head", "-2"),
    ]


def test_parse_refuses_a_cd_after_a_pipeline():
    assert argv.parse("git status && cd src && ls") is None
    assert argv.parse("ls && cd src") is None


def test_a_lone_cd_still_parses_as_a_stage():
    # Unchanged behaviour: `cd x` alone is one stage (Tier 2 doesn't list cd).
    parsed = argv.parse("cd src")
    assert parsed is not None and parsed.stages[0].argv == ("cd", "src")


@pytest.fixture
def secret_tree(tmp_path):
    ssh = tmp_path / "home" / ".ssh"
    ssh.mkdir(parents=True)
    (ssh / "config").write_text("Host x\n")
    project = tmp_path / "proj"
    project.mkdir()
    _repo(project)
    (project / "alias.txt").symlink_to(ssh / "config")
    (project / "link_ssh").symlink_to(ssh)
    (project / "plain.txt").write_text("ok\n")
    return project, ssh


@pytest.mark.parametrize(
    "command",
    [
        "git status && cat alias.txt",
        "ls && head -5 link_ssh/config",
        "cd link_ssh && ls && cat config",
        "cat plain.txt && grep Host alias.txt",
    ],
)
def test_a_later_part_that_reads_a_secret_is_not_safe(secret_tree, command):
    project, _ = secret_tree
    detector = SafeOperationDetector(project_root=str(project))
    assert detector.is_safe("Bash", {"command": command}) == (False, None)


def test_secret_reach_sees_every_part_of_a_list(secret_tree):
    project, _ = secret_tree
    assert bash_reaches_secret("git status && cat alias.txt", str(project))
    assert not bash_reaches_secret("git status && cat plain.txt", str(project))
