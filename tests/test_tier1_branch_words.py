"""
Tier 1: branch-name false positives (main/master).

Tier 1 used to contain the bare patterns ``main(?:_|\\b)`` and ``master(?:_|\\b)``.
They had no leading word boundary and no command context, so they denied any
command containing those letters: ``git fetch origin main``, ``python main.py``,
``dig example.domain``, and even a read-only grep for the pattern text itself.

These tests pin down both sides of the replacement:

* MUST_BLOCK — commands that write to main/master. All of these were blocked
  before the change (several *only* by the broad rule), so they prove the
  narrower rules lost no protection.
* MUST_ALLOW — read-only or branch-local commands that merely mention the word.
"""

import pytest

from phlegyas.tier1_dangerous import DangerousPatternDetector


@pytest.fixture
def detector():
    return DangerousPatternDetector()


# ---------------------------------------------------------------------------
# Must still BLOCK
# ---------------------------------------------------------------------------

MUST_BLOCK_GIT_WRITES = [
    # push to the protected branch, any remote, any refspec form
    "git push origin main",
    "git push origin master",
    "git push -u origin main",
    "git push upstream main",
    "git push fork master",
    "git push origin HEAD:main",
    "git push origin +feat:main",
    "git push origin HEAD:refs/heads/main",
    "git push origin :main",
    "git push origin --delete main",
    'git push origin "main"',
    "git -C /Volumes/Repos/phlegyas push origin main",
    "git fetch origin && git push origin main",
    # force pushes
    "git push --force origin main",
    "git push -f origin master",
    "git push --force-with-lease origin main",
    # deleting / renaming / moving the protected branch ref
    "git branch -D main",
    "git branch -d master",
    "git branch --delete main",
    "git branch -m main old-main",
    "git branch -M master",
    "git branch -f main HEAD~3",
    "git update-ref -d refs/heads/main",
    "git update-ref refs/heads/master deadbeef",
]

MUST_BLOCK_CHECKOUT = [
    # existing contract: switching onto main/master is denied (keeps agents off it)
    "git checkout main",
    "git checkout master",
    "git switch main",
    "git checkout -B main",
    "git switch -C master",
]

MUST_BLOCK_PRODUCTION = [
    "kubectl apply -f deploy.yaml --context production",
    "kubectl --context prod-east delete job cleanup",
    "kubectl get pods --context production-cluster",
]

MUST_BLOCK_RM_RF = [
    # real repo directories
    "rm -rf /Volumes/Repos/phlegyas",
    "rm -rf ~/Repos/some-repo",
    # temp folders are NOT exempt (see PR: static analysis can't resolve
    # "$tmpdir"/$(mktemp) and literal-path parsing adds bypass surface)
    'rm -rf "$tmpdir"',
    "rm -rf /tmp/phlegyas-test.abc123",
    "rm -rf /private/var/folders/xy/T/tmp.abc123",
]


@pytest.mark.parametrize("command", MUST_BLOCK_GIT_WRITES)
def test_git_writes_to_protected_branch_are_blocked(detector, command):
    is_dangerous, reason = detector.is_dangerous("Bash", {"command": command})
    assert is_dangerous is True, f"not blocked: {command}"
    assert "git operation" in reason.lower(), f"{command} -> {reason}"


@pytest.mark.parametrize("command", MUST_BLOCK_CHECKOUT)
def test_checkout_of_protected_branch_is_blocked(detector, command):
    is_dangerous, reason = detector.is_dangerous("Bash", {"command": command})
    assert is_dangerous is True, f"not blocked: {command}"
    assert "Production environment" in reason


@pytest.mark.parametrize("command", MUST_BLOCK_PRODUCTION)
def test_production_contexts_still_blocked(detector, command):
    is_dangerous, reason = detector.is_dangerous("Bash", {"command": command})
    assert is_dangerous is True, f"not blocked: {command}"
    assert "Production environment" in reason


@pytest.mark.parametrize("command", MUST_BLOCK_RM_RF)
def test_rm_rf_still_blocked_including_temp_dirs(detector, command):
    is_dangerous, reason = detector.is_dangerous("Bash", {"command": command})
    assert is_dangerous is True, f"not blocked: {command}"
    assert "Destructive operation" in reason


# ---------------------------------------------------------------------------
# Must now be ALLOWED (not Tier-1 dangerous)
# ---------------------------------------------------------------------------

MUST_ALLOW = [
    # the reported false positives
    "git fetch origin main",
    "git fetch -q origin main",
    "git merge origin/main",
    "git log origin/main..HEAD",
    "git rev-list --count HEAD..origin/main",
    r"grep -F 'main(?:_|\b)' phlegyas/tier1_dangerous.py",
    'rg -n "main" src/',
    # same family
    "git diff origin/main...HEAD",
    "git rebase origin/main",
    "git pull origin main",
    "git fetch origin master",
    "git log --oneline origin/master..HEAD",
    "git checkout -b fix/thing origin/main",
    "git switch -c fix/thing origin/main",
    "git worktree add ../wt -b fix/thing origin/main",
    "git checkout origin/main -- README.md",
    "git branch -d fix/old-branch",
    "git branch --contains main",
    "git push origin fix/main-menu",
    "git push origin domain-fix",
    "git push -u origin fix/branch-word-false-positives",
    'git commit -m "explain why we never push to main"',
    "git fetch origin main && git log origin/main..HEAD",
    # the old pattern had no leading \b, so substrings matched too
    "python main.py",
    "python -m pkg.__main__",
    "ls src/main/java",
    "dig example.domain",
    "cat docs/remaining.md",
]


@pytest.mark.parametrize("command", MUST_ALLOW)
def test_commands_mentioning_branch_words_are_not_blocked(detector, command):
    is_dangerous, reason = detector.is_dangerous("Bash", {"command": command})
    assert is_dangerous is False, f"false positive: {command} -> {reason}"
