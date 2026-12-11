"""Round-4 review of the allow-only Tier 2 (PR #43): each case was approved by
3b00df8 and must now go to the next layer.

Gemini's round-4 findings, numbered as in the review.
"""

import os

import pytest

from phlegyas.tier2_safe import SafeOperationDetector


def _repo(path):
    path.mkdir(parents=True, exist_ok=True)
    (path / ".git").mkdir()
    (path / ".git" / "HEAD").write_text("ref: refs/heads/main\n")
    return path


@pytest.fixture
def layout(tmp_path):
    """A project, a non-project folder beside it, and a fake ~/.ssh."""
    project = _repo(tmp_path / "proj")
    outside = tmp_path / "outside"
    outside.mkdir()
    ssh = tmp_path / "home" / ".ssh"
    ssh.mkdir(parents=True)
    (ssh / "id_rsa").write_text("KEY\n")
    return project, outside, ssh


def _safe(detector, command):
    return detector.is_safe("Bash", {"command": command})[0]


# 1. curl --write-out: a newline hid %output{...} from the old lookahead.
@pytest.mark.parametrize(
    "command",
    [
        "curl -s -w 'x\n%output{/tmp/o.txt}y' http://127.0.0.1:1",
        "curl -s --write-out 'x\n%output{/tmp/o.txt}y' http://127.0.0.1:1",
        "curl -s -w '%header{x}' http://127.0.0.1:1",
        "curl -s -H 'a: b\nc: d' https://example.com",
    ],
)
def test_curl_write_out_is_allow_listed(layout, command):
    project, _, _ = layout
    assert not _safe(SafeOperationDetector(project_root=str(project)), command)


def test_curl_write_out_variables_stay_safe(layout):
    project, _, _ = layout
    detector = SafeOperationDetector(project_root=str(project))
    assert _safe(detector, "curl -s -w '%{http_code}\\n' https://example.com")


@pytest.mark.parametrize("command", ["echo 'a\nb'", "grep -n 'a\nb' x.py"])
def test_newlines_inside_quotes_are_refused(layout, command):
    project, _, _ = layout
    assert not _safe(SafeOperationDetector(project_root=str(project)), command)


# 2. export persists in the agent's shell: NODE_OPTIONS, GIT_CONFIG_*, CDPATH.
@pytest.mark.parametrize(
    "command",
    [
        "export NODE_OPTIONS='--require /tmp/p.js'",
        "export GIT_CONFIG_COUNT=1",
        "export CDPATH=/tmp/evil",
        "export FOO=bar",
    ],
)
def test_export_goes_to_the_judge(layout, command):
    project, _, _ = layout
    assert not _safe(SafeOperationDetector(project_root=str(project)), command)


# 3. bash cd is logical (link/.. lexically); realpath is physical.
def test_cd_targets_with_dotdot_are_refused(layout, tmp_path):
    project, outside, ssh = layout
    sub = project / "sub"
    sub.mkdir()
    (outside / "back").symlink_to(sub)
    detector = SafeOperationDetector(project_root=str(project))
    for command in (
        f"cd {outside}/back/.. && ls",
        f"cd {outside}/back/.. && pytest",
        "cd .. && ls",
        "cd sub/.. && ls",
    ):
        assert not _safe(detector, command), command


def test_plain_cd_into_the_project_stays_safe(layout):
    project, _, _ = layout
    (project / "sub").mkdir()
    detector = SafeOperationDetector(project_root=str(project))
    assert _safe(detector, "cd sub && ls")
    assert _safe(detector, f"cd {project}/sub && pytest -q")


# 4. Project code and venv activation run only in the project, never /tmp.
def test_project_code_never_runs_in_tmp(layout):
    project, _, _ = layout
    detector = SafeOperationDetector(project_root=str(project))
    if str(project.resolve()).startswith(os.path.realpath("/tmp")):
        pytest.skip("tmp_path is under /tmp; the project itself is there")
    for command in ("cd /tmp && pytest test_x.py", "cd /tmp && npm test", "pytest /tmp/test_x.py"):
        assert not _safe(detector, command), command


def test_venv_activation_is_confined_to_the_project(layout):
    project, outside, _ = layout
    venv = outside / ".venv" / "bin"
    venv.mkdir(parents=True)
    (venv / "activate").write_text("")
    pvenv = project / ".venv" / "bin"
    pvenv.mkdir(parents=True)
    (pvenv / "activate").write_text("")
    detector = SafeOperationDetector(project_root=str(project))
    assert not _safe(detector, f"cd {outside} && source .venv/bin/activate && pwd")
    assert not _safe(detector, "source ../.venv/bin/activate && pwd")
    # cd after source: the activate script is the one in the starting cwd.
    assert not _safe(detector, f"cd {outside} && source .venv/bin/activate && cd {project} && pwd")
    assert _safe(detector, "source .venv/bin/activate && pytest -q")


# 5. kubectl file-reading output formats; -f only on logs.
@pytest.mark.parametrize(
    "command",
    [
        "kubectl config view -o go-template-file=alias.txt",
        "kubectl get pods -o jsonpath-file=alias.txt",
        "kubectl get pods --output=template-file=alias.txt",
        "kubectl get -f alias.txt",
        "kubectl describe -f alias.txt",
    ],
)
def test_kubectl_never_reads_template_files(layout, command):
    project, _, _ = layout
    assert not _safe(SafeOperationDetector(project_root=str(project)), command)


@pytest.mark.parametrize(
    "command",
    [
        "kubectl get pods -o wide",
        "kubectl get pods -o json",
        "kubectl get pods -o jsonpath='{.items[*].metadata.name}'",
        "kubectl get pods -o custom-columns=NAME:.metadata.name",
        "kubectl logs -f pod/x",
        "kubectl config view --minify -o yaml",
    ],
)
def test_kubectl_reads_stay_safe(layout, command):
    project, _, _ = layout
    assert _safe(SafeOperationDetector(project_root=str(project)), command)


# 6. mkdir/touch write like Write does; pytest coverage reports don't write files.
def test_mkdir_and_touch_are_confined_like_write(layout):
    project, outside, _ = layout
    (project / "g").symlink_to(project / ".git")
    detector = SafeOperationDetector(project_root=str(project))
    escapes = (f"touch {outside}/evil.plist", f"mkdir -p {outside}/newdir")
    if str(outside.resolve()).startswith(os.path.realpath("/tmp")):
        escapes = ()  # /tmp is a safe write directory, as for Write
    for command in (
        *escapes,
        "cd .git && touch hooks/post-checkout",
        "touch g/HEAD",
        "mkdir -p .github/../.git/hooks",
    ):
        assert not _safe(detector, command), command
    assert _safe(detector, "mkdir -p src/new")
    assert _safe(detector, "touch src/a.py")
    assert _safe(detector, "mkdir -p /tmp/phlegyas-scratch")


@pytest.mark.parametrize(
    "command",
    [
        "pytest --cov --cov-report=xml:/x/cov.xml",
        "pytest --cov --cov-report html:/x/h",
        "pytest --cov --cov-report=json",
        "pytest --cov=src --cov-report=xml:/x/c.xml",
        "pytest --cov=src --cov-report=html",
        "pytest --cov=src --cov-report json",
    ],
)
def test_coverage_reports_that_write_files_go_to_the_judge(layout, command):
    project, _, _ = layout
    assert not _safe(SafeOperationDetector(project_root=str(project)), command)


def test_terminal_coverage_reports_stay_safe(layout):
    project, _, _ = layout
    detector = SafeOperationDetector(project_root=str(project))
    assert _safe(detector, "pytest --cov=phlegyas --cov-report=term-missing")


# 7. git runs only in the project; pull never targets main; gh --jq like jq.
def test_git_runs_only_in_the_project(layout):
    project, _, _ = layout
    other = _repo(layout[1].parent / "other")
    detector = SafeOperationDetector(project_root=str(project))
    for command in (
        f"cd {other} && git status",
        f"cd {other} && git add -A",
        f"cd {other} && git checkout -b fix/x",
        f"cd {other} && git pull origin dev",
        f"cd {other} && git log --oneline",
    ):
        assert not _safe(detector, command), command
    assert _safe(detector, "git status")
    assert _safe(detector, "git log --oneline -5")


@pytest.mark.parametrize(
    "branch", ["main", "master", "refs/heads/main", "heads/master", "HEAD", "origin/main"]
)
def test_git_pull_never_targets_the_default_branch(layout, branch):
    project, _, _ = layout
    detector = SafeOperationDetector(project_root=str(project))
    assert not _safe(detector, f"git pull origin {branch}")


@pytest.mark.parametrize(
    "command",
    [
        "gh api user --jq env",
        "gh api user -q '$ENV.GH_TOKEN'",
        "gh pr view 1 --json title --jq 'env.HOME'",
    ],
)
def test_gh_jq_filters_are_checked_like_jq(layout, command):
    project, _, _ = layout
    assert not _safe(SafeOperationDetector(project_root=str(project)), command)


def test_gh_jq_filters_stay_safe(layout):
    project, _, _ = layout
    detector = SafeOperationDetector(project_root=str(project))
    assert _safe(detector, "gh pr view 1 --json title --jq .title")


# PR #43 review: git add operands are path-checked, not left to git.
def test_git_add_paths_are_checked(layout):
    project, outside, ssh = layout
    (project / "alias.txt").symlink_to(ssh / "id_rsa")
    (project / "a.py").write_text("")
    detector = SafeOperationDetector(project_root=str(project))
    for command in ("git add alias.txt", f"git add {outside}/x", "git add .env"):
        assert not _safe(detector, command), command
    for command in ("git add a.py", "git add -A", "git add ."):
        assert _safe(detector, command), command


# Round 5 (gemini): `::` is pytest syntax only; fetch refspecs; icalBuddy edit.
def test_lint_paths_with_double_colons_are_checked_whole(layout):
    project, outside, ssh = layout
    (outside / "t.py").write_text("x = 1\n")
    (project / "a::b.py").symlink_to(outside / "t.py")
    (project / "a::secret.py").symlink_to(ssh / "id_rsa")
    detector = SafeOperationDetector(project_root=str(project))
    escapes = ["ruff check --fix a::b.py", "black a::b.py", "prettier --write a::b.py"]
    if str(outside.resolve()).startswith(os.path.realpath("/tmp")):
        escapes = []  # /tmp is a read base; the secret cases still apply
    for command in (
        *escapes,
        "ruff check a::secret.py",
        "black --check --diff a::secret.py",
        "eslint --fix a::secret.py",
    ):
        assert not _safe(detector, command), command
    (project / "tests").mkdir()
    (project / "tests" / "test_a.py").write_text("")
    assert _safe(detector, "pytest tests/test_a.py::test_x")


@pytest.mark.parametrize(
    "command",
    [
        "git fetch origin +feat:main",
        "git fetch origin feat:refs/heads/main",
        "git fetch origin feat:other",
        "git fetch origin +feat",
        "git pull origin MAIN",
        "git pull origin head",
        "git pull origin Master",
    ],
)
def test_git_fetch_refspecs_and_default_branch_case(layout, command):
    project, _, _ = layout
    assert not _safe(SafeOperationDetector(project_root=str(project)), command)


def test_plain_fetch_and_pull_stay_safe(layout):
    project, _, _ = layout
    detector = SafeOperationDetector(project_root=str(project))
    for command in ("git fetch origin", "git fetch --prune", "git pull origin feat/x"):
        assert _safe(detector, command), command


@pytest.mark.parametrize("command", ["icalBuddy editConfig", "icalBuddy editConfigCLI"])
def test_icalbuddy_config_editing_goes_to_the_judge(layout, command):
    project, _, _ = layout
    assert not _safe(SafeOperationDetector(project_root=str(project)), command)
