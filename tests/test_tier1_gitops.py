"""Tier 1: force pushes and git clean in every spelling, and environment-name false alarms."""

import pytest

from phlegyas.tier1_dangerous import DangerousPatternDetector


def _check(command):
    return DangerousPatternDetector().is_dangerous("Bash", {"command": command})


@pytest.mark.parametrize(
    "command",
    [
        "git push --force origin feat/x",
        "git push origin feat/x --force",
        "git push origin feat/x -f",
        "git push -uf origin feat/x",
        "git -C /tmp/r push --force origin feat/x",
        "git -c user.name=x push origin feat/x --force",
        "git --git-dir /tmp/r/.git push -f",
        "git push origin +feat/x",
        "git push origin +HEAD:feat/x",
        "git push origin feat/x --force-with-lease",
        "git -C r push --force-with-lease=feat/x origin feat/x",
        "git push --mirror backup",
        "cd r && git push origin feat/x --force",
        "bash -c 'git push origin feat/x --force'",
        "echo $(git push origin feat/x -f)",
        "F=--force; git push $F origin feat/x",
        "sudo git push origin feat/x --force",
        "/opt/homebrew/bin/git push origin feat/x --force",
        "git push origin -d feat/x -f",
        "git clean -f",
        "git clean -fd",
        "git clean -xdf",
        "git clean -dfx",
        "git clean -f -d",
        "git clean -d --force",
        "git clean -fX",
        "git -C /tmp/r clean -xdf",
    ],
)
def test_force_push_and_clean_are_blocked(command):
    blocked, reason = _check(command)
    assert blocked is True, command
    assert "git operation" in reason, reason


@pytest.mark.parametrize(
    "command",
    [
        "git push origin feat/x",
        "git push -u origin feat/x",
        "git -C /tmp/r push -u origin HEAD",
        "git push origin fix/force-flag",
        "git push -o ci.skip origin feat/x",
        "git push -o force origin feat/x",
        "git push origin --delete feat/x",
        "git push --follow-tags origin feat/x",
        "git clean -nxd",
        "git clean -xdf --dry-run",
        "git clean -n",
        "git fetch origin +refs/pull/5/head:pr-5",
        "git commit -m 'fix: git push origin x --force is now caught'",
        "git log --grep='push --force'",
    ],
)
def test_ordinary_git_is_not_blocked(command):
    blocked, reason = _check(command)
    assert blocked is False, f"{command} -> {reason}"


def test_switching_to_main_says_what_to_do_instead():
    blocked, reason = _check("git switch main")
    assert blocked is True
    assert "git switch -c" in reason


NOTE = "cat >> notes/STATE.md <<'EOF'\n- seshat is live in production\nEOF\n"


@pytest.mark.parametrize(
    "command",
    [
        # Reading local files whose path or text names an environment.
        "cd /Volumes/backup/com.example/production && ls -la",
        "cd /b/production; ls logs | head; ls logs | wc -l; for d in app mcp; do ls logs/$d | tail -2; done",
        "L=/tmp/s/prod-run.log; wc -l < $L; grep -c Error $L",
        "grep production notes.md",
        "cat /srv/prod-run.log 2>/dev/null | tail -5",
        # A Markdown note, then an unrelated script.
        NOTE + '~/bin/sync-notes.sh "sync: seshat"',
        "cd /w && " + NOTE + "~/bin/sync-notes.sh x 2>&1 | tail -1",
    ],
)
def test_environment_names_in_local_reads_and_notes_are_not_blocked(command):
    blocked, reason = _check(command)
    assert blocked is False, f"{command} -> {reason}"


@pytest.mark.parametrize(
    "command",
    [
        "cd infra/production && terraform apply",
        "cd infra/production; ls; kubectl apply -f .",
        "ls; ./deploy.sh production",
        "cat deploy.txt; bash production.sh",
        "for e in production; do kubectl --context $e get pods; done",
        "echo $(kubectl --context production get pods)",
        "K=kubectl; $K --context production get pods",
        "cat x | ssh prod-host",
        "cat <(kubectl --context prod-east get pods)",
        "uniq in /mnt/prod-share/out",
        "cat prod-hosts | xargs -n1 ssh",
        "find /srv/production -name x -exec kubectl apply -f {} +",
        "sort --compress-program=./prod-tool x",
        "echo x > /mnt/prod-share/config.yaml",
        "ls() { kubectl --context production delete pod x; }; ls",
        "PATH=/tmp/prod-bin ls",
        # The note is not the only mention, is run, or expands.
        NOTE + "./deploy.sh production",
        "cat > run.md <<'EOF'\nkubectl --context production get pods\nEOF\nbash run.md",
        "cat > run.sh <<'EOF'\nkubectl --context production get pods\nEOF\n./run.sh",
        "cat >> n.md <<EOF\n$(kubectl --context production get pods)\nEOF\n",
    ],
)
def test_commands_that_could_reach_an_environment_are_still_blocked(command):
    assert _check(command)[0] is True, command


@pytest.mark.parametrize(
    "command",
    [
        "cat >> n.md <<'EOF'\nx\nEOF\nrm -rf ~/x",
        "cd /b/production && rm -rf logs",
        "cat >> n.md <<'EOF'\nrm -rf /\nEOF\n~/bin/x.sh",
    ],
)
def test_the_exemption_covers_environment_names_only(command):
    assert _check(command)[0] is True, command
