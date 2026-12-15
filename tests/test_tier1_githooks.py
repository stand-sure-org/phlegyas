"""Tier 1 git hook-bypass rules (approved 2026-12-15).

Deny: skipping hooks (`commit -n`, `--no-verify`), pointing git at other hooks
(`core.hooksPath` by -c, GIT_CONFIG_*, git config, or another global config), the
hook escape-hatch variables (SKIP=, ALLOW_*=) in front of git, and writes to the
global hook knobs (`hooks.*`). Allow: reading config, `push -n` (a dry run), and
the same variables on commands that aren't git (`pre-commit install`).
"""

import shlex

import pytest

from phlegyas.tier1_dangerous import DangerousPatternDetector


def _nest(command, shell, depth):
    for _ in range(depth):
        command = f"{shell} -c {shlex.quote(command)}"
    return command


@pytest.fixture
def detector():
    return DangerousPatternDetector()


def _bash(detector, command):
    return detector.is_dangerous("Bash", {"command": command})


@pytest.mark.unit
@pytest.mark.parametrize(
    "command",
    [
        # 1. skipping hooks
        "git commit --no-verify -m wip",
        "git commit -n -m wip",
        "git commit -nm wip",
        "git commit -anm wip",
        "git commit -m wip -n",
        "git commit --no-veri -m wip",
        "git push --no-verify",
        "git push --no-verify origin feat/x",
        "git merge --no-verify feat/x",
        "git rebase --no-verify main",
        "git am --no-verify < /tmp/p.patch",
        "/usr/bin/git commit -n -m wip",
        "git -C /tmp/repo commit -n -m wip",
        "cd /tmp/repo && git add -A && git commit --no-verify -m wip",
        "sudo git commit -n -m wip",
        "env git commit --no-verify -m wip",
        "bash -c 'git commit --no-verify -m wip'",
        "echo $(git commit -n -m wip)",
        # 2. core.hooksPath overrides
        "git -c core.hooksPath=/dev/null commit -m wip",
        "git -c core.hookspath= commit -m wip",
        "git -c CORE.HOOKSPATH=/tmp/empty push origin feat/x",
        "git --config-env=core.hooksPath=EMPTY commit -m wip",
        "GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=core.hooksPath GIT_CONFIG_VALUE_0=/dev/null git commit -m wip",
        "env GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=core.hooksPath GIT_CONFIG_VALUE_0= git commit -m x",
        "GIT_CONFIG_PARAMETERS=\"'core.hooksPath'='/dev/null'\" git commit -m wip",
        "GIT_CONFIG_GLOBAL=/dev/null git commit -m wip",
        "HOME=/tmp git commit -m wip",
        "XDG_CONFIG_HOME=/tmp git push origin feat/x",
        "git config core.hooksPath /dev/null",
        "git config --global core.hooksPath /tmp/empty",
        "git config --global --unset core.hooksPath",
        "git config --unset-all core.hooksPath",
        "git config --replace-all core.hooksPath /tmp",
        "git config --add core.hooksPath /tmp",
        "git config set core.hooksPath /tmp",
        "git config unset --global core.hooksPath",
        "git config --global --remove-section core",
        # 3. escape-hatch variables in front of git
        "SKIP=gitleaks git commit -m wip",
        "SKIP=prevent-commits-to-default-branch git commit -m wip",
        "ALLOW_DEFAULT_BRANCH=1 git commit -m wip",
        "ALLOW_GITLEAKS_BYPASS=1 git commit -m wip",
        "ALLOW_SENSITIVE_FILES=1 git commit -m wip",
        "ALLOW_LARGE_COMMIT=1 git commit -m wip",
        "ALLOW_CI_CONFIG_EDIT=1 git commit -m wip",
        "ALLOW_SKIPPED_TESTS=1 git commit -m wip",
        "env ALLOW_DEFAULT_BRANCH=1 git commit -m wip",
        "export ALLOW_DEFAULT_BRANCH=1 && git commit -m wip",
        "export SKIP=gitleaks; git commit -m wip",
        # 4. the global hook knobs
        "git config hooks.allowDefaultBranch true",
        "git config --global hooks.gitleaks false",
        "git config --local hooks.noGitleaksBypass false",
        "git config hooks.sensitiveFiles false",
        "git config hooks.blastRadius false",
        "git config hooks.caseCollisions false",
        "git config --global hooks.allowForcePushDefault true",
        "git config hooks.ledger false",
        "git config hooks.speckit false",
        "git config hooks.conflictMarkers false",
        "git config hooks.largeFiles false",
        "git config hooks.ciAndTestAudit false",
        "git config --unset hooks.gitleaks",
        "git config set hooks.gitleaks false",
        "git config --global --remove-section hooks",
        "git -c hooks.gitleaks=false commit -m wip",
        "GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=hooks.allowDefaultBranch GIT_CONFIG_VALUE_0=true git commit -m x",
        # review: exported config, heredoc shells, includes, aliases, sudo, variables
        "export GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=core.hooksPath GIT_CONFIG_VALUE_0=; git commit -m x",
        "export GIT_CONFIG_GLOBAL=/dev/null; git commit -m x",
        "export XDG_CONFIG_HOME=/tmp && git push origin feat/x",
        "bash <<'EOF'\ngit commit --no-verify -m x\nEOF",
        "sh -s <<'EOF'\ngit commit -n -m x\nEOF",
        "git config --local include.path /tmp/x.cfg",
        "git -c include.path=/tmp/x.cfg commit -m x",
        "git config --global includeIf.gitdir:~/src/.path /tmp/y.cfg",
        "git -c alias.ci='commit --no-verify' ci -m x",
        "git config alias.ci '!git commit -n'",
        "git config --global alias.yolo 'commit -nm'",
        "sudo ALLOW_DEFAULT_BRANCH=1 git commit -m x",
        "F=--no-verify; git commit $F -m x",
        'F=--no-verify && git push "$F" origin feat/x',
        "git commit $FLAGS --no-verify -m x",
        # walker review: variable heads, xargs, find -exec, case, prefixes
        "G=git; $G commit -n -m x",
        "echo | xargs git commit --no-verify -m x",
        "find . -maxdepth 0 -exec git commit -n -m x ';'",
        "GIT commit -n -m x",
        "Git push --no-verify",
        "exec git commit -n -m x",
        "command git commit -n -m x",
        "nohup git push --no-verify &",
        "nice -n 5 git commit -n -m x",
        "time git commit -n -m x",
        _nest("git commit --no-verify -m x", "sh", 6),
    ],
)
def test_git_hook_bypasses_are_denied(detector, command):
    dangerous, reason = _bash(detector, command)
    assert dangerous
    assert "hook" in reason.lower()


@pytest.mark.unit
@pytest.mark.parametrize(
    "command",
    [
        "git commit -m wip",
        "git commit -m 'skip -n and --no-verify in the message'",
        "git commit -m -n",
        "git commit -F /tmp/msg-n.txt",
        "git commit --amend --no-edit",
        "git push origin feat/x",
        "git push -n origin feat/x",
        "git push --dry-run origin feat/x",
        "git rebase -n main",
        "git config --get core.hooksPath",
        "git config core.hooksPath",
        "git config --global --get-all hooks.gitleaks",
        "git config --list --show-origin",
        "git config get core.hooksPath",
        "git config --global user.name 'Someone'",
        "git config core.autocrlf false",
        "git -c user.name=bot commit -m wip",
        "git -c core.editor=true commit --amend",
        "git log --grep=no-verify",
        "git grep -n 'core.hooksPath'",
        "grep -rn 'SKIP=' .",
        "echo 'git commit --no-verify'",
        "SKIP=gitleaks pre-commit run --all-files",
        "GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=core.hooksPath GIT_CONFIG_VALUE_0= pre-commit install --install-hooks",
        "ALLOW_DEFAULT_BRANCH=1 make test",
        "GIT_AUTHOR_NAME=bot git commit -m wip",
        "GIT_DIR=/tmp/repo/.git git status",
        "~/.claude/hooks/work-state-sync.sh 'sync: notes'",
        "git hook run pre-commit",
        "git config alias.st status",
        "git -c alias.lg='log --oneline' lg",
        "git config --get include.path",
        'F=wip; git commit -m "$F"',
        "MSG='skip --no-verify'; git commit -m \"$MSG\"",
        "git commit $EXTRA -m wip",
        "bash <<'EOF'\ngit commit -m x\nEOF",
        "export GIT_AUTHOR_NAME=bot; git commit -m x",
        "git commit -q -m \"$(cat <<'EOF'\nDocs: SKIP=gitleaks and hooks.gitleaks false skip"
        ' checks; never use --no-verify\nEOF\n)"',
    ],
)
def test_ordinary_git_and_non_git_uses_are_allowed(detector, command):
    assert not _bash(detector, command)[0]
