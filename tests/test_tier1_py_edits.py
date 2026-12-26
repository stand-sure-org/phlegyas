"""Tier 1 environment names in the prose of a Python text edit (python3 - <<'EOF')."""

import pytest

from phlegyas.tier1_dangerous import DangerousPatternDetector


def _check(command):
    return DangerousPatternDetector().is_dangerous("Bash", {"command": command})


def _py(body, before="", opener="python3 -", tail="", after=""):
    return f"{before}{opener} <<'EOF'{tail}\n{body}\nEOF\n{after}"


EDIT = "p='notes/a.md'; s=open(p).read()\ns=s.replace('old', 'It is live in production now.')\nopen(p,'w').write(s)"


@pytest.mark.parametrize(
    "command",
    [
        _py(EDIT),
        _py(EDIT, before="cd ~/w && "),
        _py(EDIT, opener="python3 -I -"),
        _py(EDIT, opener="python -"),
        _py(EDIT, after="git diff --stat"),
        _py(EDIT, tail=" && git diff --stat"),
        _py(EDIT, after='~/bin/sync-notes.sh "sync: x" 2>&1 | tail -1'),
        _py(EDIT, after="grep -n live README.md | head"),
        _py(EDIT, after="export PYTHONPATH=$PWD; git diff --stat"),
        _py(
            "import sys\np=sys.argv[1]; s=open(p).read()\n"
            "s=s.replace('''a\n''', '''the prod-east cluster\n''')\nopen(p,'w').write(s)",
            opener="python3 -I - README.md",
        ),
        _py("import re\n# the production floor\ns=re.sub(r'a', 'b', open('x.py').read())"),
        _py(
            "from pathlib import Path\n"
            "def sub(path, old, new):\n"
            "    p = Path(path); s = p.read_text(); assert old in s, (path, old[:60])\n"
            "    p.write_text(s.replace(old, new, 1))\n"
            "sub('src/a.py', 'x', '''    # In production the ledger sees only this\n    # one path.\n''')"
        ),
        _py("import json, textwrap\nprint(textwrap.dedent('  in production\\n'))"),
        "cat > /tmp/n.txt <<'A'\nhello\nA\n" + _py(EDIT),
    ],
)
def test_prose_in_a_text_edit_is_not_blocked(command):
    blocked, reason = _check(command)
    assert blocked is False, f"{command} -> {reason}"


RUN = "'kubectl --context production get pods'"


@pytest.mark.parametrize(
    "command",
    [
        # The script can run a program or reach the network.
        _py(f"import os\nos.system({RUN})"),
        _py(f"import subprocess\nsubprocess.run({RUN}, shell=True)"),
        _py(f"import re, os\nos.system({RUN})"),
        _py(f"from os import system\nsystem({RUN})"),
        _py("import urllib.request as u\nu.urlopen('http://x/ production')"),
        _py(f"import pathlib\npathlib.os.system({RUN})"),
        _py(f"import pathlib as p\np.os.system({RUN})"),
        _py(f"import pathlib\nq = pathlib\nq.os.system({RUN})"),
        _py(f"from pathlib import os\nos.system({RUN})"),
        _py(f"from pathlib import *\nos.system({RUN})"),
        _py(f"import sys\nsys.modules['os'].system({RUN})"),
        _py(f"__import__('os').system({RUN})"),
        _py(f"eval('x'); x = {RUN}"),
        _py(f"f = exec; x = {RUN}"),
        _py(f"import pathlib\ngetattr(pathlib, 'o' + 's').system({RUN})"),
        _py(f"().__class__.__base__.__subclasses__(); x = {RUN}"),
        _py(f"__builtins__['eval']('x'); x = {RUN}"),
        _py(f"import re\nglobals()['re'].enum.sys; x = {RUN}"),
        _py(f"breakpoint(); x = {RUN}"),
        _py(f"import re, helper\nx = {RUN}"),
        _py(f"from . import re\nx = {RUN}"),
        # A path object holds the posixpath module; frames hold the builtins.
        _py(f"from pathlib import Path\nPath('x').parser.os.system({RUN})"),
        _py(f"from pathlib import Path\nPath('x')._flavour.os.system({RUN})"),
        _py(f"(i for i in ()).gi_frame.f_builtins['eval']('x'); x = {RUN}"),
        _py(
            "from pathlib import Path\nmatch Path('x'):\n    case Path(parser=q):\n"
            f"        [q][0]; x = {RUN}"
        ),
        # Something else decides what python3 is, or the line isn't its own command.
        _py(EDIT, before="PATH=/tmp/x:$PATH; "),
        _py(EDIT, before="export PYTHONSTARTUP=/tmp/x; "),
        _py(EDIT, before="nc somewhere 80 \\\n"),
        _py("p = '/mnt/prod-share/x\\nq r'.split()[0]\nopen(p, 'w').write('a')"),
        # The name is a path, a bare value or an identifier.
        _py("open('/mnt/prod-share/x', 'w').write('a b')"),
        _py("open('/mnt/prod-share/my file', 'w').write('a b')"),
        _py("open('deploy/overlays/production/k.yaml', 'w').write('a b')"),
        _py("d = 'production'\nopen(f'/mnt/{d}/x', 'w').write('a b')"),
        _py("d = 'x'\nopen(f'/mnt/production/{d}', 'w').write('a b')"),
        _py("production = 1"),
        _py("x = b'a production b'"),
        # It doesn't parse.
        _py("kubectl --context production get pods"),
        _py("x = ' production"),
        # The shell expands the body, or something runs the output.
        f"python3 - <<EOF\n{EDIT}\nEOF\n",
        "python3 - <<EOF\nx = '$(kubectl --context production get pods)'\nEOF\n",
        _py(f"print({RUN})", tail=" | bash"),
        _py(f"print({RUN})", tail=" | /bin/sh"),
        _py(f"print({RUN})", tail=" > /tmp/run; . /tmp/run"),
        _py(f"print({RUN})", before="eval $(", after=")"),
        _py(f"print({RUN})", before="$(\n", after=")"),
        _py(f"print({RUN})", before="{ ", after="} | sh"),
        _py(f"print({RUN})", before="{ ", after="} > /tmp/run\nless /tmp/run"),
        _py(f"print({RUN})", before="while true; do ", after="done | tee run.txt"),
        # The body isn't a heredoc at all, so the shell runs it.
        "cat <<'A'\npython3 - <<'EOF'\nA\n'kubectl' '--context production'\nEOF\n",
        "echo \"\npython3 - <<'EOF'\nx = ' $(kubectl --context production get pods)'\nEOF\n\"",
        "true # python3 - <<'EOF'\n'kubectl' '--context production'\nEOF\n",
        "true #; python3 - <<'EOF'\n'kubectl' '--context production'\nEOF\n",
        "python3 - \\<<'EOF'\n'kubectl' '--context production'\nEOF\n",
        # Another program reads the heredoc.
        _py(EDIT, opener="bash -s -"),
        _py(EDIT, opener="python3 /tmp/x.py -"),
        _py(EDIT, opener="python3 -m tool -"),
        _py(EDIT, opener="python3 -c 'x' -"),
        _py(EDIT, opener="/mnt/tools/python3 -"),
        _py(EDIT, opener="PYTHONSTARTUP=/tmp/x python3 -"),
        _py(EDIT, opener="ssh host python3 -"),
        _py(EDIT, opener="python3 - > /tmp/out"),
        # The rest of the command names the environment or uses the file.
        _py(EDIT, after="kubectl --context production get pods"),
        _py(EDIT, after="./deploy.sh production"),
        _py(EDIT, after="cat notes/a.md | tee x"),
        _py(EDIT, opener="python3 - run.txt", after="cp run.txt x"),
        _py(EDIT, opener="python3 - /srv/production/x"),
        _py("open('run.sh','w').write(" + RUN + ")", after="./run.sh"),
        _py("open('run.sh','w').write(" + RUN + ")", after="bash run*"),
        _py("open('Makefile','w').write('a:\\n\\t' " + RUN + ")", after="make a"),
        _py("open('package.json','w').write(" + RUN + ")", after="npm test"),
        _py("open('tasks.py','w').write(" + RUN + ")", after="~/bin/run-tasks"),
    ],
)
def test_scripts_that_could_reach_an_environment_are_still_blocked(command):
    assert _check(command)[0] is True, command


@pytest.mark.parametrize(
    "command",
    [
        _py(EDIT, after="rm -rf ~/x"),
        _py(EDIT, after="git push origin x --force"),
    ],
)
def test_the_exemption_covers_environment_names_only(command):
    assert _check(command)[0] is True, command
