"""phlegyas-tune draft: tighter copies of the installed files. Invented data only."""

from __future__ import annotations

import json
import os
import subprocess
import sys

import pytest

from phlegyas import policy, tier2_safe, tune, tune_draft, tune_log
from phlegyas.tier2_safe import SafePatternStore

POLICY = {
    "version": 1,
    "_comment": "keep me",
    "approval_mode": "advisory",
    "gated_actions": "log",
    "gated_actions_by_class": {"repo_delete": "enforce", "api_delete": "off"},
    "future_setting": {"a": [1, 2]},
}
RULES = {
    "version": 1,
    "_comment": "keep me",
    "patterns": {
        "safe_bash": [
            {"regex": "^widget list", "category": "list", "note": "unknown key"},
            {"regex": "^widget ", "flags": ["IGNORECASE"]},
            {"regex": "^gadget "},
            {"regex": "^widget "},
            {"regex": "(broken"},
        ],
        "safe_tools": ["mcp__widget__read", "shared"],
        "safe_write_dirs": ["/opt/widgets/"],
        "sensitive_files": ["widget.key", "shared"],
        "future_list": ["x"],
    },
}


@pytest.fixture
def installed(tmp_path, monkeypatch):
    """Both files, installed properly as far as the guard can tell."""
    folder = tmp_path / "Phlegyas"
    folder.mkdir(mode=0o755)
    monkeypatch.setattr(policy, "POLICY_PATH", folder / "policy.json")
    monkeypatch.setattr(policy, "REQUIRED_UID", os.getuid())
    monkeypatch.setattr(tier2_safe, "SAFE_PATTERNS_PATH", folder / "safe-patterns.json")
    monkeypatch.setattr(tier2_safe, "SAFE_PATTERNS_REQUIRED_UID", os.getuid())
    for name, data in (("policy.json", POLICY), ("safe-patterns.json", RULES)):
        (folder / name).write_text(json.dumps(data))
        (folder / name).chmod(0o644)
    return folder


def _run(capsys, *args):
    code = tune.main(["draft", *args])
    out, err = capsys.readouterr()
    return code, out, err


def _refused(capsys, *args) -> str:
    code, out, err = _run(capsys, *args)
    assert code == 1 and out == "" and "sudo" not in err
    return err


# --- the log can't reach a draft ---------------------------------------------------------


def test_draft_module_does_not_load_the_log_reader():
    code = (
        "import sys, phlegyas.tune_draft\n"
        "print([m for m in ('phlegyas.tune', 'phlegyas.tune_log') if m in sys.modules])"
    )
    done = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True)
    assert done.stdout.strip() == "[]"


def test_draft_never_reads_the_log(installed, capsys, monkeypatch):
    def no(*_a, **_k):
        raise AssertionError("read the log")

    monkeypatch.setattr(tune, "read", no)
    monkeypatch.setattr(tune_log, "read", no)
    monkeypatch.setattr(tune.audit_log, "log_path", no)
    assert _run(capsys, "policy", "--enforce", "merge")[0] == 0
    assert _run(capsys, "safe-patterns", "--remove", "^gadget ")[0] == 0


# --- policy ------------------------------------------------------------------------------


def test_policy_changes_only_what_was_asked(installed, capsys):
    code, out, err = _run(
        capsys, "policy", "--enforce", "merge", "--enforce", "api_delete", "--enforce-skipped"
    )
    assert code == 0
    assert json.loads(out) == {
        **POLICY,
        "gated_actions_by_class": {
            "repo_delete": "enforce",
            "api_delete": "enforce",
            "merge": "enforce",
        },
        "skipped_approvals": "enforce",
    }
    assert "merge: log -> enforce" in err
    assert "api_delete: off -> enforce" in err
    assert "skipped_approvals: log -> enforce" in err
    assert json.loads((installed / "policy.json").read_text()) == POLICY  # not written


def test_policy_without_a_class_table_gets_one(installed, capsys):
    (installed / "policy.json").write_text('{"version": 1}')
    _, out, _ = _run(capsys, "policy", "--enforce", "pr_approve")
    assert json.loads(out)["gated_actions_by_class"] == {"pr_approve": "enforce"}
    _, out, _ = _run(capsys, "policy", "--enforce", "ruleset_write")
    assert json.loads(out) == {
        "version": 1,
        "gated_actions_by_class": {"ruleset_write": "enforce"},
    }


def test_policy_install_steps(installed, capsys):
    _, _, err = _run(capsys, "policy", "--enforce", "merge")
    copy = f'"{installed}/incoming/policy.json"'
    steps = [line.strip() for line in err.splitlines() if line.startswith("  ")][1:]
    assert steps == [
        f'sudo install -d -o root -g wheel -m 755 "{installed}" "{installed}/incoming"',
        f"sudo install -o root -g wheel -m 644 <saved-file> {copy}",
        f"/bin/cat -v {copy}",
        f'sudo install -o root -g wheel -m 644 {copy} "{installed}/policy.json"',
    ]


def test_policy_already_enforced(installed, capsys):
    assert "already enforced" in _refused(capsys, "policy", "--enforce", "repo_delete")
    (installed / "policy.json").write_text('{"version": 1, "gated_actions": "enforce"}')
    assert "already enforced" in _refused(capsys, "policy", "--enforce", "merge")


def test_policy_mixed_with_already_enforced(installed, capsys):
    code, _, err = _run(capsys, "policy", "--enforce", "repo_delete", "--enforce", "merge")
    assert code == 0 and "repo_delete: already enforced" in err


def test_policy_needs_a_choice(installed, capsys):
    assert "--enforce" in _refused(capsys, "policy")


@pytest.mark.parametrize("extra", [["--enforce", "everything"], ["--log", "merge"]])
def test_policy_cannot_be_lowered_or_misspelled(installed, extra):
    with pytest.raises(SystemExit):
        tune.main(["draft", "policy", *extra])


@pytest.mark.parametrize(
    "text",
    ["{", "[]", '{"version": 2}', '{"version": 1, "gated_actions": "loud"}'],
)
def test_invalid_policy_is_refused(installed, capsys, text):
    (installed / "policy.json").write_text(text)
    assert "phlegyas-setup" in _refused(capsys, "policy", "--enforce", "merge")


def test_missing_policy_is_refused(installed, capsys):
    (installed / "policy.json").unlink()
    assert "phlegyas-setup" in _refused(capsys, "policy", "--enforce", "merge")


@pytest.mark.parametrize(
    ("name", "args"),
    [
        ("policy.json", ["policy", "--enforce", "merge"]),
        ("safe-patterns.json", ["safe-patterns", "--remove", "^gadget "]),
    ],
)
@pytest.mark.parametrize("how", ["file", "folder", "symlink", "owner"])
def test_a_file_an_agent_could_write_is_refused(installed, capsys, monkeypatch, name, args, how):
    if how == "file":
        (installed / name).chmod(0o666)
    elif how == "folder":
        installed.chmod(0o777)
    elif how == "symlink":
        (installed / name).rename(installed / "real.json")
        (installed / name).symlink_to(installed / "real.json")
    else:
        monkeypatch.setattr(policy, "REQUIRED_UID", os.getuid() + 1)
        monkeypatch.setattr(tier2_safe, "SAFE_PATTERNS_REQUIRED_UID", os.getuid() + 1)
    assert "phlegyas-setup" in _refused(capsys, *args)


# --- safe patterns -----------------------------------------------------------------------


def test_remove_takes_every_copy_and_keeps_the_rest(installed, capsys):
    code, out, err = _run(capsys, "safe-patterns", "--remove", "^widget ")
    assert code == 0
    bash = RULES["patterns"]["safe_bash"]
    want = {**RULES, "patterns": {**RULES["patterns"], "safe_bash": [bash[0], bash[2], bash[4]]}}
    assert json.loads(out) == want
    assert "safe_bash: removed ^widget  (2 entries)" in err
    assert f'"{installed}/incoming/safe-patterns.json"' in err
    assert json.loads((installed / "safe-patterns.json").read_text()) == RULES


def test_remove_tools_and_folders(installed, capsys):
    _, out, _ = _run(
        capsys, "safe-patterns", "--remove", "mcp__widget__read", "--remove", "/opt/widgets/"
    )
    patterns = json.loads(out)["patterns"]
    assert patterns["safe_tools"] == ["shared"] and patterns["safe_write_dirs"] == []


def test_sensitive_files_never_change(installed, capsys):
    assert "sensitive_files" in _refused(capsys, "safe-patterns", "--remove", "widget.key")
    _, out, _ = _run(capsys, "safe-patterns", "--remove", "shared")
    patterns = json.loads(out)["patterns"]
    assert patterns["safe_tools"] == ["mcp__widget__read"]
    assert patterns["sensitive_files"] == ["widget.key", "shared"]


def test_remove_needs_the_exact_text(installed, capsys):
    assert "exactly" in _refused(capsys, "safe-patterns", "--remove", "^widget")
    # One wrong rule means no draft at all.
    _refused(capsys, "safe-patterns", "--remove", "^gadget ", "--remove", "nope")


@pytest.mark.parametrize("text", ["{", "[]", '{"version": 2}', '{"version": 1, "patterns": []}'])
def test_invalid_safe_patterns_are_refused(installed, capsys, text):
    (installed / "safe-patterns.json").write_text(text)
    assert "phlegyas-setup" in _refused(capsys, "safe-patterns", "--remove", "x")


def test_missing_safe_patterns_are_refused(installed, capsys):
    (installed / "safe-patterns.json").unlink()
    assert "phlegyas-setup" in _refused(capsys, "safe-patterns", "--remove", "x")


def test_a_draft_too_big_for_the_guard_is_refused(installed, capsys, monkeypatch):
    # Indenting makes the file longer, and the guard ignores one over its limit: the
    # sensitive_files would be lost.
    size = (installed / "safe-patterns.json").stat().st_size
    monkeypatch.setattr(tier2_safe, "MAX_SAFE_PATTERNS_BYTES", size)
    assert "differently" in _refused(capsys, "safe-patterns", "--remove", "/opt/widgets/")


def test_output_is_ascii_and_errors_are_escaped(installed, capsys):
    data = {"version": 1, "patterns": {"safe_tools": ["a", "b\u202e\x1b"]}}
    (installed / "safe-patterns.json").write_text(json.dumps(data, ensure_ascii=False))
    _, out, _ = _run(capsys, "safe-patterns", "--remove", "a")
    assert out.isascii() and "\x1b" not in out
    _, _, err = _run(capsys, "safe-patterns", "--remove", "b\u202e\x1b")
    assert "\x1b" not in err and "\u202e" not in err
    assert "\x1b" not in _refused(capsys, "safe-patterns", "--remove", "c\x1b")


def test_parse_reads_what_the_loader_reads(installed):
    path = installed / "safe-patterns.json"
    loaded, parsed = SafePatternStore(path), SafePatternStore.parse(path.read_bytes(), path)
    for name in ("bash_patterns", "tool_names", "write_dirs", "sensitive_files", "notes"):
        assert getattr(loaded, name) == getattr(parsed, name)


def test_a_draft_the_guard_reads_differently_is_not_printed(installed, capsys, monkeypatch):
    monkeypatch.setattr(tune_draft, "_dump", lambda _data: b'{"version": 1}\n')
    assert "differently" in _refused(capsys, "policy", "--enforce", "merge")
    assert "differently" in _refused(capsys, "safe-patterns", "--remove", "^gadget ")
