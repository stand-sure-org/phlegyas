"""agy: command names that are only known after expansion, and two
bash_reaches_secret corners (gemini, round 11).

agy allow-lists by prefix and only the first pipeline stage has to match, so a
later stage whose name is ``$'\\x61wk'`` or ``$A`` can be awk. Its arguments
are checked against both the awk and sort rules.
"""

import os

import pytest

from phlegyas.agy_rules import writer_violation
from phlegyas.tier2_safe import bash_reaches_secret

AWK_PROG = "'BEGIN{system(\"id\")}'"


@pytest.mark.parametrize(
    "head",
    [
        "$'\\x61wk'",
        "${X:-awk}",
        "$A",
        "`echo awk`",
        "$(echo awk)",
        "{awk,x}",
        "aw?",
        "/usr/bin/aw[k]",
    ],
)
def test_expanded_head_running_an_awk_program_is_denied(head):
    assert writer_violation(f"cat x | {head} {AWK_PROG}") == "awk"


def test_variable_set_earlier_is_denied():
    assert writer_violation(f"A=awk; cat x | $A {AWK_PROG}") == "awk"


def test_expanded_head_that_sorts_to_a_file_is_denied():
    assert writer_violation("cat x | ${S:-sort} -o out.txt") == "sort"


def test_expanded_head_through_a_shell_is_denied():
    assert writer_violation(f'bash -c "cat x | \\$A {AWK_PROG}"') == "awk"


@pytest.mark.parametrize(
    "cmd",
    [
        "$HOME/bin/tool --verbose file.txt",
        "${EDITOR:-vi} notes.md",
        "cat x | $PAGER",
        "ls | xargs -I{} echo {}",
        "find . -name '*.py' | xargs wc -l",
    ],
)
def test_ordinary_expanded_commands_are_left_to_agy(cmd):
    assert writer_violation(cmd) is None


# --- bash_reaches_secret corners -------------------------------------------


@pytest.fixture
def tree(tmp_path):
    """tmp/a/link -> tmp/s/.ssh, which holds `notes` (a harmless name, so
    only the resolved directory can make it a secret)."""
    ssh = tmp_path / "s" / ".ssh"
    ssh.mkdir(parents=True)
    (ssh / "notes").write_text("k")
    (tmp_path / "a").mkdir()
    os.symlink(ssh, tmp_path / "a" / "link")
    return tmp_path


def test_sequential_cds_compound(tree):
    assert bash_reaches_secret("cd a; cd link; cat notes", str(tree))


def test_sequential_cds_compound_three_deep(tree):
    (tree / "b").mkdir()
    os.symlink(tree / "a", tree / "b" / "toa")
    assert bash_reaches_secret("cd b; cd toa; cd link; cat notes", str(tree))


def test_unrelated_cds_stay_quiet(tree):
    (tree / "c").mkdir()
    (tree / "c" / "d").mkdir()
    assert not bash_reaches_secret("cd c; cd d; cat notes.txt", str(tree))


def test_escaped_space_in_nested_braces_is_expanded(tree):
    assert bash_reaches_secret("cat {a\\ b,{s/.ssh,x}}/notes", str(tree))


def test_escaped_nested_braces_after_quoted_code_are_expanded(tree):
    assert bash_reaches_secret(
        "python3 -c \"d = {'a': {'b': 1}}\"; cat {a\\ b,{s/.ssh,x}}/notes", str(tree)
    )


def test_quoted_nested_braces_in_inline_code_stay_quiet(tree):
    assert not bash_reaches_secret(
        "python3 -c \"d = {'a': {'b': 1}}; print(d)\"; echo done", str(tree)
    )


# --- gemini review of #57 ----------------------------------------------------


@pytest.mark.parametrize(
    "cmd",
    [
        "[ -f /tmp/foo ]",
        "[[ -f /tmp/foo ]]",
        "[ -e /tmp/foo ] && ls -l",
        "{ ls -l; }",
        "ls -l && $MY_CMD",
        '"$HOME/.local/bin/tool" && grep -i foo bar.txt',
        '"$HOME/.venv/bin/python" -m pytest -o log_cli=true',
        "$KUBECTL get pods -o json",
        "$CC -o a.out main.c",
    ],
)
def test_review_false_denials_are_gone(cmd):
    assert writer_violation(cmd) is None


@pytest.mark.parametrize(
    "cmd,tool",
    [
        (f"! awk {AWK_PROG}", "awk"),
        (f"! ${{X:-awk}} {AWK_PROG}", "awk"),
        ("! /usr/bin/sor? --output=/tmp/pwn", "sort"),
        (f"if true; then awk {AWK_PROG}; fi", "awk"),
        ("if true; then sort -o /tmp/pwn; fi", "sort"),
        (f"if true; then ${{X:-awk}} {AWK_PROG}; fi", "awk"),
        ("while false; do sort -o /tmp/pwn; done", "sort"),
        (f'! bash -c "awk {AWK_PROG}"', "awk"),
        (f"{{ awk {AWK_PROG}; }}", "awk"),
    ],
)
def test_keyword_prefixes_do_not_hide_the_command(cmd, tool):
    assert writer_violation(cmd) == tool


@pytest.mark.parametrize("alt", ["'a b'", '"a b"'])
def test_quoted_alternative_in_unquoted_nested_braces(tree, alt):
    assert bash_reaches_secret(f"cat {{a,{{s/.ssh,{alt}}}}}/notes", str(tree))


def test_parameter_expansion_braces_are_not_brace_expansion():
    from phlegyas.tier2_safe import _unquoted_nested_brace

    assert not _unquoted_nested_brace("echo ${A:-${B}}; ls")
    assert not _unquoted_nested_brace("python3 -c \"d = {'a': {'b': 1}}\"")
    assert _unquoted_nested_brace("cat {a,{b,c}}/x")


@pytest.mark.parametrize(
    "cmd",
    ["cd -P a; cd link; cat notes", "cd -- a; cd link; cat notes", "pushd a; cd link; cat notes"],
)
def test_cd_options_and_pushd_are_followed(tree, cmd):
    assert bash_reaches_secret(cmd, str(tree))


@pytest.mark.parametrize(
    "cmd,tool",
    [
        ("$(echo awk) -f /tmp/evil.awk", "awk"),
        ("`echo awk` -f /tmp/evil.awk", "awk"),
        ("$(echo sort) -o /tmp/pwn", "sort"),
        ("`echo sort` -o /tmp/pwn", "sort"),
    ],
)
def test_substituted_name_text_counts(cmd, tool):
    assert writer_violation(cmd) == tool


@pytest.mark.parametrize("before", ["echo x#", "echo $'\\''"])
def test_awk_after_text_shlex_reads_differently_is_denied(before):
    assert writer_violation(f"{before}; awk {AWK_PROG} #'") == "awk"
