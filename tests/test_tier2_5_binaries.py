"""Tier 2.5 pinned binaries: hash AND an allowed subcommand.

A ``binaries`` section in trusted-scripts.json pins a program by SHA-256 and
lists the subcommands it may run without a prompt. Each subcommand can refuse
flags (``pr watch --on-merge`` runs an executable). Only an absolute or ``~/``
path matches: a bare name is resolved by the agent's shell, not the guard.
Runtimes before this feature skip the section (its key is not a path), so a
rollback approves nothing rather than every subcommand.
"""

from __future__ import annotations

import hashlib
import json
import os
import shlex
from pathlib import Path

import pytest

from phlegyas import tier2_5_trust
from phlegyas.tier1_dangerous import DangerousPatternDetector
from phlegyas.tier2_5_trust import ScriptTrustStore

UID = os.getuid()

SUBCOMMANDS = [
    {"words": ["audit"]},
    {"words": ["dirty"]},
    {"words": ["hooks", "doctor"]},
    {"words": ["pr", "watch"], "deny_flags": ["--on-merge"]},
]


@pytest.fixture
def binary(tmp_path: Path) -> Path:
    path = tmp_path / "bin" / "mytool"
    path.parent.mkdir()
    path.write_bytes(b"\x7fELF" + b"\0" * (3 * 1024 * 1024))  # bigger than the script limit
    path.chmod(0o755)
    return Path(os.path.realpath(path))


def _sha(path: Path) -> str:
    return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()


def _store(tmp_path: Path, data: dict) -> ScriptTrustStore:
    path = tmp_path / "store" / "trusted-scripts.json"
    path.parent.mkdir(exist_ok=True)
    path.write_text(json.dumps(data))
    return ScriptTrustStore(path, required_uid=UID)


def _pinned(tmp_path, binary, **extra) -> ScriptTrustStore:
    entry = {"content_hash": _sha(binary), "subcommands": SUBCOMMANDS, **extra}
    return _store(tmp_path, {"binaries": {str(binary): entry}})


def _trusted(store, command) -> bool:
    return store.is_trusted("Bash", {"command": command})[0]


@pytest.mark.unit
@pytest.mark.parametrize(
    "args",
    [
        "audit",
        "audit --json --include-archived",
        "dirty --depth 3",
        "hooks doctor",
        "pr watch 67 --repo o/r --timeout 30m",
    ],
)
def test_pinned_binary_with_an_allowed_subcommand_is_trusted(tmp_path, binary, args):
    assert _trusted(_pinned(tmp_path, binary), f"{shlex.quote(str(binary))} {args}")


@pytest.mark.unit
@pytest.mark.parametrize(
    "args",
    [
        "",  # no subcommand
        "fix --apply",  # not listed
        "hooks install-global",  # not listed (and Tier 1 denies it anyway)
        "hooks",  # a prefix of a listed subcommand is not that subcommand
        "--org x audit",  # flags before the subcommand: their values could pose as one
        "--json audit",
        "pr watch 67 --on-merge ./deploy.sh",  # runs an executable
        "pr watch 67 --on-merge=./deploy.sh",
        "AUDIT",
        "audit; touch /tmp/x",  # not one plain invocation
        "audit | tee /tmp/x",
    ],
)
def test_other_invocations_are_not_trusted(tmp_path, binary, args):
    assert not _trusted(_pinned(tmp_path, binary), f"{shlex.quote(str(binary))} {args}")


@pytest.mark.unit
def test_bare_name_is_not_trusted(tmp_path, binary):
    # The agent's shell picks which `mytool` runs (its PATH), so the hash proves nothing.
    assert not _trusted(_pinned(tmp_path, binary), "mytool audit")


@pytest.mark.unit
def test_through_a_shell_is_not_trusted(tmp_path, binary):
    assert not _trusted(_pinned(tmp_path, binary), f"/bin/bash {binary} audit")


@pytest.mark.unit
def test_a_changed_binary_is_not_trusted(tmp_path, binary):
    store = _pinned(tmp_path, binary)
    binary.write_bytes(b"swapped")
    trusted, why = store.is_trusted("Bash", {"command": f"{binary} audit"})
    assert not trusted
    assert why.startswith("hash_mismatch:")


@pytest.mark.unit
def test_a_symlinked_path_is_not_trusted(tmp_path, binary):
    link = tmp_path / "link"
    link.symlink_to(binary)
    assert not _trusted(_pinned(tmp_path, binary), f"{link} audit")


@pytest.mark.unit
def test_entry_without_subcommands_is_dropped(tmp_path, binary):
    # A binary pin must say which subcommands it allows; it never means "all".
    store = _store(tmp_path, {"binaries": {str(binary): {"content_hash": _sha(binary)}}})
    assert not _trusted(store, f"{binary} audit")
    assert store.list_binaries() == {}


@pytest.mark.unit
@pytest.mark.parametrize(
    "subcommands",
    [
        [],
        [{"words": []}],
        [{"words": "audit"}],
        [{"words": ["audit"], "deny_flags": "--x"}],
        [{"words": ["audit"], "extra": 1}],
        ["audit"],
    ],
)
def test_malformed_subcommands_drop_the_entry(tmp_path, binary, subcommands):
    entry = {"content_hash": _sha(binary), "subcommands": subcommands}
    store = _store(tmp_path, {"binaries": {str(binary): entry}})
    assert not _trusted(store, f"{binary} audit")


@pytest.mark.unit
def test_tier1_still_denies_install_global(tmp_path, binary):
    # Tier 1 runs before Tier 2.5; the pin can't approve what Tier 1 denies.
    from phlegyas import tier1_deny

    rules = tmp_path / "deny-patterns.json"
    rules.write_text(
        json.dumps({"version": 1, "deny": [{"command": ["mytool", "hooks", "install-global"]}]})
    )
    tier1_deny_path = tier1_deny.DENY_PATTERNS_PATH
    tier1_deny.DENY_PATTERNS_PATH = rules
    try:
        assert DangerousPatternDetector().is_dangerous(
            "Bash", {"command": f"{binary} hooks install-global"}
        )[0]
    finally:
        tier1_deny.DENY_PATTERNS_PATH = tier1_deny_path


@pytest.mark.unit
def test_scripts_keep_the_small_size_limit(tmp_path, binary):
    # A script entry for a big file still never matches: only binaries get the bigger limit.
    store = _store(tmp_path, {str(binary): {"content_hash": _sha(binary)}})
    assert not _trusted(store, str(binary))


@pytest.mark.unit
def test_binaries_and_scripts_coexist(tmp_path, binary):
    script = tmp_path / "bin" / "deploy.sh"
    script.write_text("#!/bin/bash\necho hi\n")
    script = Path(os.path.realpath(script))
    data = {
        str(script): {"content_hash": _sha(script)},
        "binaries": {str(binary): {"content_hash": _sha(binary), "subcommands": SUBCOMMANDS}},
    }
    store = _store(tmp_path, data)
    assert _trusted(store, str(script))
    assert _trusted(store, f"{binary} audit")


@pytest.mark.unit
def test_a_runtime_without_this_feature_ignores_the_section(tmp_path, binary):
    # 0.9.x loads top-level keys as script paths and drops any that isn't absolute.
    data = {"binaries": {str(binary): {"content_hash": _sha(binary), "subcommands": SUBCOMMANDS}}}
    assert not tier2_5_trust._valid_entry("binaries", data["binaries"])


@pytest.mark.unit
def test_trust_binary_and_round_trip(tmp_path, binary):
    store = ScriptTrustStore()
    store.trust_binary(
        str(binary),
        [["audit"], ["pr", "watch"]],
        deny_flags={"pr watch": ["--on-merge"]},
        note="v0.1.0",
    )
    path = tmp_path / "store" / "trusted-scripts.json"
    path.parent.mkdir()
    path.write_text(store.to_json())
    loaded = ScriptTrustStore(path, required_uid=UID)
    assert _trusted(loaded, f"{binary} audit")
    assert not _trusted(loaded, f"{binary} pr watch 1 --on-merge x")
    assert loaded.list_binaries()[str(binary)]["note"] == "v0.1.0"
    assert loaded.verify() == []
    binary.write_bytes(b"swapped")
    assert [p["issue"] for p in loaded.verify()] == ["hash_mismatch"]
