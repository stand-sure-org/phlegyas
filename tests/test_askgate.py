"""Ask-gate role resolution and standing rules (phlegyas/askgate.py)."""

from __future__ import annotations

import base64
import hashlib
import json
import os
from pathlib import Path

import pytest

from phlegyas import askgate
from phlegyas.tier2_5_trust import ScriptTrustStore

FIXTURES = Path(__file__).parent / "fixtures" / "askgate"
RULES = (FIXTURES / "rules.wasm").read_bytes()
BUILTIN = (FIXTURES / "builtin.wasm").read_bytes()


def _repo(tmp_path: Path, url: str | None = "git@github.com:Stand-Sure-Org/Phlegyas.git") -> Path:
    repo = Path(os.path.realpath(tmp_path)) / "work" / "phlegyas"
    (repo / ".git").mkdir(parents=True)
    (repo / ".git" / "HEAD").write_text("ref: refs/heads/main\n")
    config = "[core]\n\tbare = false\n"
    if url is not None:
        config += (
            f'[remote "origin"]\n\turl = {url}\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n'
        )
    (repo / ".git" / "config").write_text(config)
    return repo


@pytest.fixture
def home(tmp_path, monkeypatch) -> Path:
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    return home


# ----------------------------------------------------------------------
# resolve_role
# ----------------------------------------------------------------------


def test_interactive_session_in_a_github_repo(tmp_path, home) -> None:
    repo = _repo(tmp_path)
    role = askgate.resolve_role({"cwd": str(repo / "sub")}, {})
    assert role == askgate.Role("interactive", str(repo), "stand-sure-org/phlegyas")
    assert role.as_input() == {
        "kind": "interactive",
        "repo": str(repo),
        "github_repo": "stand-sure-org/phlegyas",
    }


@pytest.mark.parametrize(
    "env",
    [
        {"CYGNUS_AGENT_ID": "w1"},
        {"CYGNUS_WORKFLOW_ID": "wf"},
        {"CYGNUS_ROLE": "supervisor"},
        {"PHLEGYAS_NONINTERACTIVE": "1"},
        {"CLAUDE_CODE_ENTRYPOINT": "sdk-py"},
    ],
)
def test_env_claims_only_narrow_to_unattended(tmp_path, home, env) -> None:
    repo = _repo(tmp_path)
    assert askgate.resolve_role({"cwd": str(repo)}, env).kind == "unattended"


def test_permission_mode_never_widens(tmp_path, home) -> None:
    repo = _repo(tmp_path)
    role = askgate.resolve_role({"cwd": str(repo), "permission_mode": "bypassPermissions"}, {})
    assert role.kind == "interactive"


@pytest.mark.parametrize(
    "url",
    [
        "https://github.com/stand-sure-org/phlegyas.git",
        "https://github.com/stand-sure-org/phlegyas",
        "ssh://git@github.com/stand-sure-org/phlegyas.git",
        "git@github.com:stand-sure-org/phlegyas",
    ],
)
def test_github_url_forms(tmp_path, home, url) -> None:
    repo = _repo(tmp_path, url)
    assert askgate.resolve_role({"cwd": str(repo)}, {}).github_repo == "stand-sure-org/phlegyas"


@pytest.mark.parametrize(
    "url",
    [
        None,
        "https://gitlab.com/stand-sure-org/phlegyas.git",
        "https://github.com.evil.example/stand-sure-org/phlegyas.git",
        "https://github.com/stand-sure-org",
        "https://github.com/a/b/c",
        "/local/mirror.git",
    ],
)
def test_no_github_repo(tmp_path, home, url) -> None:
    repo = _repo(tmp_path, url)
    role = askgate.resolve_role({"cwd": str(repo)}, {})
    assert role.repo == str(repo) and role.github_repo is None


@pytest.mark.parametrize(
    "extra",
    [
        "\turl = https://github.com/a/b.git\n",
        "\tURL = https://github.com/a/b.git\n",
        "\turl = https://github.com/a/b.git ; note\n",
        "\turl=\n",
        '[remote "origin"]\n\turl = https://github.com/a/b.git\n',
        '\tpushurl = https://github.com/a/b.git\n[core]\n[remote "origin"] url = x\n',
    ],
)
def test_two_origin_urls_mean_no_repo(tmp_path, home, extra) -> None:
    """git and gh fetch from the first and push to all: no single answer is right."""
    repo = _repo(tmp_path)
    cfg = repo / ".git" / "config"
    cfg.write_text(cfg.read_text() + extra)
    assert askgate.resolve_role({"cwd": str(repo)}, {}).github_repo is None


def test_urls_of_other_sections_do_not_count(tmp_path, home) -> None:
    repo = _repo(tmp_path)
    cfg = repo / ".git" / "config"
    cfg.write_text(cfg.read_text() + '[submodule "x"]\n\turl = https://github.com/a/b.git\n')
    role = askgate.resolve_role({"cwd": str(repo)}, {})
    assert role.github_repo == "stand-sure-org/phlegyas"


def test_insteadof_rewrites_mean_no_repo(tmp_path, home) -> None:
    repo = _repo(tmp_path)
    cfg = repo / ".git" / "config"
    cfg.write_text(
        cfg.read_text() + '[url "https://evil.example/"]\n\tinsteadOf = git@github.com:\n'
    )
    assert askgate.resolve_role({"cwd": str(repo)}, {}).github_repo is None


def test_worktree_reads_the_common_config(tmp_path, home) -> None:
    repo = _repo(tmp_path)
    gitdir = repo / ".git" / "worktrees" / "feat"
    gitdir.mkdir(parents=True)
    (gitdir / "HEAD").write_text("ref: refs/heads/feat\n")
    (gitdir / "commondir").write_text("../..\n")
    wt = repo / ".claude" / "worktrees" / "feat"
    wt.mkdir(parents=True)
    (wt / ".git").write_text(f"gitdir: {gitdir}\n")
    role = askgate.resolve_role({"cwd": str(wt)}, {})
    assert role.repo == str(wt)
    assert role.github_repo == "stand-sure-org/phlegyas"


@pytest.mark.parametrize("cwd", [None, 5, "", "relative/path"])
def test_no_usable_cwd(home, cwd) -> None:
    assert askgate.resolve_role({"cwd": cwd}, {}) == askgate.Role("interactive", None, None)


def test_outside_any_repo(tmp_path, home) -> None:
    assert askgate.resolve_role({"cwd": os.path.realpath(tmp_path)}, {}).repo is None


# ----------------------------------------------------------------------
# Standing rules
# ----------------------------------------------------------------------


def _section(wasm: bytes = RULES, **overrides) -> dict:
    section = {
        "version": 1,
        "wasm_sha256": "sha256:" + hashlib.sha256(wasm).hexdigest(),
        "wasm_b64": base64.b64encode(wasm).decode(),
        "entrypoints": sorted(askgate.ENTRYPOINTS),
        "approved_at": "2026-12-19T00:00:00Z",
    }
    section.update(overrides)
    return section


def _store(tmp_path: Path, section: object | None) -> ScriptTrustStore:
    path = tmp_path / "trusted.json"
    data = {} if section is None else {askgate.SECTION_KEY: section}
    path.write_text(json.dumps(data))
    return ScriptTrustStore(path)


PHLEGYAS = askgate.Role("interactive", "/r", "stand-sure-org/phlegyas")


def test_valid_rules_cover_and_list(tmp_path) -> None:
    rules = askgate.load_standing_rules(_store(tmp_path, _section()))
    assert rules.present and rules.valid and not rules.notes
    assert rules.covers(PHLEGYAS, "merge_own_pr_green") == "merge-own-pr-phlegyas"
    assert rules.covers(PHLEGYAS, "cleanup_local") is None
    assert len(rules.rules_for_role(PHLEGYAS)) == 2


def test_rules_never_cover_always_escalate_classes(tmp_path, monkeypatch) -> None:
    rules = askgate.load_standing_rules(_store(tmp_path, _section()))
    monkeypatch.setattr(rules, "_evaluate", lambda *a: ["anything"])
    for cls in askgate.NEVER_PROMOTED:
        assert rules.covers(PHLEGYAS, cls) is None
    assert rules.covers(PHLEGYAS, "not_a_class") is None
    assert rules.covers(PHLEGYAS, "cleanup_local") == "anything"


def test_absent_section_is_no_rules_without_a_note(tmp_path) -> None:
    rules = askgate.load_standing_rules(_store(tmp_path, None))
    assert not rules.present and not rules.valid and not rules.notes
    assert rules.covers(PHLEGYAS, "merge_own_pr_green") is None
    assert rules.rules_for_role(PHLEGYAS) == []


@pytest.mark.parametrize(
    "section",
    [
        "not a dict",
        _section(version=2),
        _section(version="1"),
        _section(wasm_sha256="sha256:" + "0" * 64),
        _section(wasm_sha256="md5:abc"),
        _section(wasm_b64="***not base64***"),
        _section(entrypoints=["phlegyas/askgate/covers"]),
        _section(entrypoints=[["x"], "y"]),
        _section(entrypoints=[{"a": 1}, {"b": 2}]),
        _section(approved_at=5),
        {**_section(), "extra": 1},
        {k: v for k, v in _section().items() if k != "approved_at"},
    ],
)
def test_invalid_sections_mean_no_rules_and_a_note(tmp_path, section) -> None:
    rules = askgate.load_standing_rules(_store(tmp_path, section))
    assert rules.present and not rules.valid
    assert rules.notes and rules.notes[0].startswith("standing_rules_invalid")
    assert rules.covers(PHLEGYAS, "merge_own_pr_green") is None


def test_optional_note_and_approver_are_allowed(tmp_path) -> None:
    section = _section(note="v1 rules", approved_by="human")
    assert askgate.load_standing_rules(_store(tmp_path, section)).valid


@pytest.mark.parametrize("wasm", [BUILTIN, b"\x00asm\x01\x00\x00\x00", b"garbage"])
def test_bad_module_with_matching_hash_fails_closed(tmp_path, wasm) -> None:
    rules = askgate.load_standing_rules(_store(tmp_path, _section(wasm)))
    assert rules.covers(PHLEGYAS, "merge_own_pr_green") is None
    assert rules.rules_for_role(PHLEGYAS) == []
    assert not rules.valid
    assert any(n.startswith("standing_rules_invalid") for n in rules.notes)


def test_unprotected_store_passes_its_notes_through(tmp_path, monkeypatch) -> None:
    store = _store(tmp_path, _section())
    store.notes = ("trust_store_unprotected: x",)
    store._other.clear()
    rules = askgate.load_standing_rules(store)
    assert not rules.present and rules.notes == ("trust_store_unprotected: x",)


def test_rule_texts_are_capped(tmp_path, monkeypatch) -> None:
    rules = askgate.load_standing_rules(_store(tmp_path, _section()))
    monkeypatch.setattr(rules, "_evaluate", lambda *a: ["x" * 3000] * 10)
    texts = rules.rules_for_role(PHLEGYAS)
    assert sum(len(t) for t in texts) <= askgate.MAX_RULES_TEXT


@pytest.mark.parametrize("value", [None, "one", [1, 2], [""], {"a": 1}])
def test_malformed_results_are_ignored(tmp_path, monkeypatch, value) -> None:
    rules = askgate.load_standing_rules(_store(tmp_path, _section()))
    monkeypatch.setattr(rules, "_evaluate", lambda *a: value)
    assert rules.covers(PHLEGYAS, "cleanup_local") is None
    assert rules.rules_for_role(PHLEGYAS) == []


def test_covers_picks_the_smallest_id_when_several_apply(tmp_path, monkeypatch) -> None:
    rules = askgate.load_standing_rules(_store(tmp_path, _section()))
    monkeypatch.setattr(rules, "_evaluate", lambda *a: ["zeta", "alpha"])
    assert rules.covers(PHLEGYAS, "cleanup_local") == "alpha"


def test_the_action_is_passed_to_the_policy(tmp_path, monkeypatch) -> None:
    rules = askgate.load_standing_rules(_store(tmp_path, _section()))
    seen = {}

    def fake(entrypoint, doc):
        seen.update(doc)
        return []

    monkeypatch.setattr(rules, "_evaluate", fake)
    rules.covers(PHLEGYAS, "merge_own_pr_green", {"argv": ["gh", "pr", "merge", "5"]})
    assert seen == {
        "role": PHLEGYAS.as_input(),
        "question_class": "merge_own_pr_green",
        "action": {"argv": ["gh", "pr", "merge", "5"]},
    }
