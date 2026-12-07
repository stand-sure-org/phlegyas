"""
Tier 1's inline-interpreter rules (python -c, perl -e) look only at the code
argument, not at the rest of the command line.

Before, `-c\\s+.*(?:rmtree|unlink|remove)` let `.*` run past the end of the
code into later commands, so `python -c 'print(1)'; echo "worktree removed"`
was denied as destructive.
"""

import pytest

from phlegyas.tier1_dangerous import DangerousPatternDetector


@pytest.fixture
def detector():
    return DangerousPatternDetector()


DESTRUCTIVE_INLINE = [
    "python3 -c \"import shutil; shutil.rmtree('.')\"",
    "python -c 'import os; os.remove(\"f\")'",
    "python3.12 -c \"import os; os.unlink('/important')\"",
    "python3 -I -c \"import shutil; shutil.rmtree('build')\"",
    "python3 -c\"import os; os.remove('x')\"",
    "cd /repo && python3 -c \"import os; os.unlink('a')\"",
    "echo start; python -c 'import shutil; shutil.rmtree(\"/\")'",
    "python -c import\\ os\\;os.remove\\(\\'x\\'\\)",
    "python3 -c \"import pathlib\npathlib.Path('x').unlink()\"",
    "perl -e 'use File::Path; rmtree(\".\");'",
    "perl -e 'unlink \"/important\"'",
    "perl -w -e 'remove(\"file.txt\")'",
]

HARMLESS_INLINE = [
    "python -c 'import phlegyas; print(phlegyas.__version__)'; echo \"worktree removed\"",
    'python3 -c "print(1)" && git worktree remove /tmp/x',
    "python -c 'import sys; print(sys.version)' | grep remove",
    "python3 -c 'print(2)'; echo unlink later",
    "perl -e 'print 1' && echo removed",
    "python3 -c \"import json\" > out.txt; echo 'rmtree is a function name'",
]


@pytest.mark.parametrize("command", DESTRUCTIVE_INLINE)
def test_destructive_inline_code_is_still_denied(detector, command):
    is_dangerous, reason = detector.is_dangerous("Bash", {"command": command})
    assert is_dangerous is True, command
    assert "Destructive operation" in reason


@pytest.mark.parametrize("command", HARMLESS_INLINE)
def test_keyword_outside_the_inline_code_is_not_denied(detector, command):
    is_dangerous, reason = detector.is_dangerous("Bash", {"command": command})
    assert is_dangerous is False, f"{command!r} -> {reason}"


def test_options_with_values_before_the_code_flag_are_seen(detector):
    cmd = "python3 -W ignore -c \"import shutil; shutil.rmtree('x')\""
    assert detector.is_dangerous("Bash", {"command": cmd})[0] is True
