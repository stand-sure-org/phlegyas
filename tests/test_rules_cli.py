"""phlegyas-rules CLI (phlegyas/rules_cli.py)."""

from __future__ import annotations

import io
import json
import os
import tarfile
from datetime import UTC, datetime
from pathlib import Path

import pytest

from phlegyas import askgate, rules_cli, tier2_5_trust, trust_cli
from phlegyas.tier2_5_trust import ScriptTrustStore

FIXTURES = Path(__file__).parent / "fixtures" / "askgate"
RULES = FIXTURES / "rules.wasm"
BUNDLE = FIXTURES / "rules-bundle.tar.gz"
BUILTIN = FIXTURES / "builtin.wasm"


@pytest.fixture
def store(tmp_path) -> Path:
    script = tmp_path / "s.sh"
    script.write_text("echo hi\n")
    path = tmp_path / "trusted.json"
    seed = ScriptTrustStore(path)
    seed.trust(str(script), note="seed")
    path.write_text(seed.to_json())
    return path


def _run(capsys, *argv) -> tuple[int, str, str]:
    code = rules_cli.main(list(argv))
    out, err = capsys.readouterr()
    return code, out, err


@pytest.mark.parametrize("module", [RULES, BUNDLE])
def test_build_prints_the_store_with_the_section(capsys, store, module) -> None:
    code, out, err = _run(capsys, "--store", str(store), "build", str(module), "--note", "v1")
    assert code == 0
    steps = [s for s in err.splitlines() if s.startswith("  ")]
    incoming = f'/incoming/{tier2_5_trust.TRUST_STORE_PATH.name}"'
    assert len(steps) == 4 and all(incoming in s for s in steps[1:])
    assert "<saved-file>" in steps[1] and "sudo" not in steps[2]
    assert steps[3].startswith("  sudo install") and "<saved-file>" not in steps[3]
    data = json.loads(out)
    section = data[askgate.SECTION_KEY]
    assert section["note"] == "v1" and section["entrypoints"] == sorted(askgate.ENTRYPOINTS)
    assert askgate.decode_section(section) == RULES.read_bytes()
    assert any(k.startswith("/") for k in data), "existing scripts are kept"


def test_built_store_loads_and_survives_phlegyas_trust(capsys, store, tmp_path) -> None:
    _, out, _ = _run(capsys, "--store", str(store), "build", str(RULES))
    built = tmp_path / "built.json"
    built.write_text(out)
    rules = askgate.load_standing_rules(ScriptTrustStore(built))
    assert rules.valid
    other = tmp_path / "other.sh"
    other.write_text("true\n")
    assert trust_cli.main([str(other), "--store", str(built)]) == 0
    after = json.loads(capsys.readouterr().out)
    assert after[askgate.SECTION_KEY] == json.loads(out)[askgate.SECTION_KEY]


def test_bundle_rego_source_is_never_pinned(capsys, store) -> None:
    _, out, _ = _run(capsys, "--store", str(store), "build", str(BUNDLE))
    assert "package phlegyas.askgate" not in askgate.decode_section(
        json.loads(out)[askgate.SECTION_KEY]
    ).decode("latin-1")


@pytest.mark.parametrize("module", [BUILTIN, FIXTURES / "rules.rego"])
def test_build_refuses_bad_modules(capsys, store, module) -> None:
    code, out, err = _run(capsys, "--store", str(store), "build", str(module))
    assert code == 1 and out == "" and "Error" in err


def test_build_refuses_wrong_entrypoints(capsys, store, monkeypatch) -> None:
    real = rules_cli.opa_wasm.Policy

    class OneEntry(real):
        def __init__(self, wasm):
            super().__init__(wasm)
            self.entrypoints = {askgate.COVERS: 0}

    monkeypatch.setattr(rules_cli.opa_wasm, "Policy", OneEntry)
    code, _, err = _run(capsys, "--store", str(store), "build", str(RULES))
    assert code == 1 and "entrypoints" in err


def test_bundle_without_policy_wasm(capsys, store, tmp_path) -> None:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        info = tarfile.TarInfo("/data.json")
        info.size = 2
        tar.addfile(info, io.BytesIO(b"{}"))
    bundle = tmp_path / "b.tar.gz"
    bundle.write_bytes(buf.getvalue())
    code, _, err = _run(capsys, "--store", str(store), "build", str(bundle))
    assert code == 1 and "policy.wasm" in err


def test_section_timestamp_and_hash() -> None:
    now = datetime(2026, 12, 19, 8, 0, tzinfo=UTC)
    section = rules_cli.build_section(RULES.read_bytes(), now=now)
    assert section["approved_at"] == "2026-12-19T08:00:00Z"
    assert "note" not in section


def test_remove(capsys, store, tmp_path) -> None:
    _, out, _ = _run(capsys, "--store", str(store), "build", str(RULES))
    built = tmp_path / "built.json"
    built.write_text(out)
    code, out, _ = _run(capsys, "--store", str(built), "remove")
    assert code == 0 and askgate.SECTION_KEY not in json.loads(out)
    code, out, err = _run(capsys, "--store", str(store), "remove")
    assert code == 1 and out == ""


def test_show(capsys, store, tmp_path) -> None:
    code, out, _ = _run(capsys, "--store", str(store), "show")
    assert code == 0 and "No standing rules" in out
    _, built_json, _ = _run(capsys, "--store", str(store), "build", str(RULES))
    built = tmp_path / "built.json"
    built.write_text(built_json)
    code, out, _ = _run(capsys, "--store", str(built), "show")
    assert code == 0 and json.loads(out)["valid"] is True
    data = json.loads(built_json)
    data[askgate.SECTION_KEY]["version"] = 9
    built.write_text(json.dumps(data))
    code, out, _ = _run(capsys, "--store", str(built), "show")
    assert code == 1 and json.loads(out)["valid"] is False


def _repo(tmp_path: Path) -> Path:
    repo = Path(os.path.realpath(tmp_path)) / "w" / "phlegyas"
    (repo / ".git").mkdir(parents=True)
    (repo / ".git" / "HEAD").write_text("ref: refs/heads/main\n")
    (repo / ".git" / "config").write_text(
        '[remote "origin"]\n\turl = https://github.com/stand-sure-org/phlegyas.git\n'
    )
    return repo


def test_check_a_candidate_module(capsys, tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    repo = _repo(tmp_path)
    code, out, _ = _run(
        capsys, "check", "--wasm", str(BUNDLE), "--cwd", str(repo), "--class", "merge_own_pr_green"
    )
    result = json.loads(out)
    assert code == 0 and result["covered_by"] == "merge-own-pr-phlegyas"
    assert len(result["rules_for_role"]) == 2
    _, out, _ = _run(
        capsys, "check", "--wasm", str(RULES), "--cwd", str(repo), "--unattended",
        "--class", "merge_own_pr_green",
    )  # fmt: skip
    result = json.loads(out)
    assert result["role"]["kind"] == "unattended" and result["covered_by"] is None


def test_check_installed_rules(capsys, store, tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    code, out, _ = _run(capsys, "--store", str(store), "check", "--cwd", str(tmp_path))
    result = json.loads(out)
    assert code == 0 and result["valid"] is False and result["rules_for_role"] == []
