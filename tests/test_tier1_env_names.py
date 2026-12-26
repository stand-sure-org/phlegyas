"""Tier 1 environment names: the word "reproduction", 2>&1, and local copies."""

import pytest

from phlegyas.tier1_dangerous import DangerousPatternDetector

SRC = "/Volumes/T7/x/production/Backups"


def _check(command):
    return DangerousPatternDetector().is_dangerous("Bash", {"command": command})


@pytest.mark.parametrize(
    "command",
    [
        "python3 - <<'EOF'\nprint('Include reproduction steps')\nEOF",
        "./triage.sh --title 'Reproduction steps'",
        "cat reproduction.md; ./x.sh",
        "cat /srv/prod-run.log 2>&1 | tail -5",
        "ls /b/production 2>&1",
        "ls /b/production >/dev/null 2>&1",
    ],
)
def test_reproduction_and_stderr_redirects_are_not_blocked(command):
    blocked, reason = _check(command)
    assert blocked is False, f"{command} -> {reason}"


@pytest.mark.parametrize(
    "command",
    [
        "ssh coreproduction",
        "ssh re-production",
        "./x.sh reproduction production",
        "cat x > /mnt/prod-share/y",
        "cat x 2>&1 > /mnt/prod-share/y",
        "cat /srv/prod-run.log >&1file",
        "cat /srv/prod-x | b''ash 2>&1",
    ],
)
def test_names_and_writes_beside_those_are_still_blocked(command):
    assert _check(command)[0] is True, command


@pytest.mark.parametrize(
    "command",
    [
        f"cp -Rp {SRC} ~/work/",
        f"cp {SRC}/a.txt {SRC}/b.txt /tmp/out",
        f"cp -R -p '{SRC}/a b' ~/work/ 2>&1 | tail -3",
        f"cp {SRC}/*.txt ~/work/ 2>/dev/null",
        f"mkdir -m 700 ~/work && cp -Rp {SRC} ~/work/",
        f"mkdir -p ~/work/a; cp -a {SRC} ~/work/a && ls -la ~/work/a | wc -l",
        "cd /b/production && ls && cp notes.txt ~/work/notes.txt",
        "L=/tmp/prod-run.log; grep -c cp $L",
        "ls /b/production && mkdir -p ~/work/a /private/tmp/b",
        "ls /b/production && mkdir -m u=rwx,go= /Volumes/T7/a",
        f"cp {SRC}/x /Users/someone/work/",
    ],
)
def test_local_copy_out_of_a_named_folder_is_not_blocked(command):
    blocked, reason = _check(command)
    assert blocked is False, f"{command} -> {reason}"


@pytest.mark.parametrize(
    "command",
    [
        # The destination names the environment, or might be in it.
        "cp x /mnt/prod-share/",
        f"cp {SRC}/x /mnt/prod/",
        f"cp {SRC}/x /mnt/PROD",
        "cd /mnt/prod-share && cp /tmp/x .",
        "cd /mnt/prod-share && cp /tmp/x sub/y",
        "cd /mnt/prod-share && mkdir x",
        "cd /mnt/prod-share && cp /tmp/x '~/y'",
        f"mkdir /mnt/prod/x && cp {SRC}/x ~/work/",
        f"cp {SRC}/x /tmp/../mnt/other",
        f"cp {SRC}/x /mnt/pr*d-share/",
        f"cp {SRC}/x /mnt/{{a,b}}/",
        # Variables: which value the copy sees isn't worth guessing.
        f"cp {SRC}/x $D",
        f'cp {SRC}/x "$D/y"',
        "D=/mnt/prod-share; false && D=/tmp; cp /tmp/x $D",
        "D=/tmp; for D in /mnt/prod-share; do cp /tmp/x $D/y; done",
        "D=/tmp; printf -v D /mnt/prod-share; cp /tmp/x $D/y",
        f"cp {SRC}/x $(echo /tmp/y)",
        f"cp {SRC}/x `echo /tmp/y`",
        f"cp {SRC}/x ~/work/y `echo /mnt/other`",
        f"cp {SRC}/x ~/work/y <(echo a)",
        # The shell drops a comment; the last word before it is the destination.
        "cp /tmp/x /mnt/prod-share # ~/work/y",
        "cp /tmp/x /mnt/prod-share #~/work/y",
        # `2` is an operand here, so it is the destination.
        "cd /mnt/prod-share && cp /tmp/x /tmp/y 2 >/dev/null",
        # Options that change what cp does or where it writes.
        "cp -t /mnt/prod-share /tmp/x /tmp/y",
        "cp --target-directory=/mnt/prod-share /tmp/x /tmp/y",
        f"cp -s {SRC}/x /tmp/y",
        f"cp -l {SRC}/x /tmp/y",
        "cd /mnt/prod-share && cp /tmp/x /tmp/y -f",
        f"cp {SRC}/x",
        # Places whose files the system or a shell runs.
        f"cp {SRC}/x ~/Library/LaunchAgents/x.plist",
        f"cp {SRC}/x /Library/LaunchDaemons/x.plist",
        f"cp {SRC}/x ~/bin/x",
        f"cp {SRC}/x ~/Applications/x",
        f"cp {SRC}/x /usr/local/bin/x",
        f"cp {SRC}/x /opt/homebrew/x",
        f"cp {SRC}/x /etc/hosts",
        f"cp {SRC}/x /private/etc/hosts",
        f"cp {SRC}/x '/Volumes/Macintosh HD/etc/hosts'",
        "cd /b/production && mkdir ~/Library/x",
        f"cp -- {SRC}/x /tmp/y",
        "cd /b/production && mkdir -m $(id) /tmp/y",
        "cd /b/production && mkdir -m /mnt/other /tmp/y",
        # Another HOME moves ~/.
        "HOME=/mnt/prod-share; cp /tmp/x ~/y",
        "HOME=/mnt/prod-share cp /tmp/x ~/y",
        "export HOME=/mnt/prod-share; cp /tmp/x ~/y",
        "for HOME in /mnt/prod-share; do cp /tmp/x ~/y; done",
        "printf -v HOME /mnt/prod-share; cp /tmp/x ~/y",
        "cp /tmp/x ~/y; HOME=/mnt/prod-share",
        # Wrappers hide which program runs.
        "env /mnt/prod-tools/cp /tmp/a /tmp/b",
        "env -S'deploy prod-east' cp /tmp/a /tmp/b",
        f"sudo cp {SRC}/x /tmp/y",
        f"find {SRC} -name x -exec cp {{}} /tmp/y +",
        # Dotfiles that arrive through a directory.
        "cp /b/production/.gitconfig ~/work/",
        "cp -R /b/production/.config ~/work",
        "cp -R /b/production/.config/ ~/work",
        "cp -R /b/production/. ~/work/",
        "cp -R /b/production/ ~/",
        "cp -R /b/production/ /Users/someone",
        "cp -R /b/production/ /users//someone/",
        "cp -R /b/production/ /home/someone/",
        "cp -R /b/production/ /",
        # Settings and credentials that would retarget later commands.
        "cp .env.production .env",
        "cp .env.production /tmp/env",
        "cp /b/production/kubeconfig ~/.kube/config",
        "cp /b/production/kubeconfig ~/work/",
        "cp /b/production/id_rsa ~/work/key",
        "cp /b/production/.aws/credentials ~/work/x",
        f"cp {SRC}/x ~/.zshrc",
        f"cp {SRC}/x ~/.config/tool/x",
        "cp /b/production/{.env,x} ~/work/",
        # Anything else in the command.
        f"cp {SRC}/x ~/work/ && kubectl --context prod-east get pods",
        f"cp {SRC}/x ~/work/ && rm -r {SRC}/x",
        f"cp {SRC}/run.sh ~/work/ && bash ~/work/run.sh",
        f"cp {SRC}/run.sh ~/work/ && ~/work/run.sh",
        f"cp {SRC}/x ~/work/ && echo done > ~/work/log",
        f"ls {SRC} | xargs -I{{}} cp {{}} /tmp/y",
        "cp() { kubectl --context production delete pod x; }; cp a /tmp/b",
        f"PATH=/tmp/bin cp {SRC}/x /tmp/y",
        # Other ways to copy or move.
        f"mv {SRC}/x ~/work/",
        f"ditto {SRC} ~/work/",
        f"rsync -a {SRC}/ ~/work/",
        "rsync -a prod-host:/x ~/work/",
        "scp prod-host:/x ~/work/",
        "aws s3 cp s3://prod-bucket/x ~/work/",
        "kubectl cp prod-ns/pod:/x ~/work/x",
        "docker cp prod-app:/x ~/work/x",
        "sed -i '' s/a/b/ deploy/overlays/production/kustomization.yaml",
        "NODE_ENV=production npm start",
    ],
)
def test_copies_that_could_reach_an_environment_are_still_blocked(command):
    assert _check(command)[0] is True, command
