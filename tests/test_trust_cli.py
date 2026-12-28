"""phlegyas-trust: edits are printed for a human to install with sudo, never written."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from phlegyas import tier2_5_trust
from phlegyas.trust_cli import build_parser, main


@pytest.fixture
def script(tmp_path: Path) -> Path:
    path = tmp_path / "deploy.sh"
    path.write_text("#!/bin/bash\necho deploying\n")
    return path


@pytest.fixture
def dep(tmp_path: Path) -> Path:
    path = tmp_path / "policy.sh"
    path.write_text("ALLOWED=x\n")
    return path


@pytest.fixture
def installed(tmp_path, monkeypatch):
    """Point the CLI at a 'protected' store owned by the test user."""
    path = tmp_path / "Phlegyas" / "trusted-scripts.json"
    monkeypatch.setattr(tier2_5_trust, "TRUST_STORE_PATH", path)
    monkeypatch.setattr(tier2_5_trust, "REQUIRED_UID", os.getuid())

    def install(text: str) -> Path:
        path.parent.mkdir(exist_ok=True)
        path.write_text(text)
        path.chmod(0o644)
        return path

    return install


def _emitted(capsys) -> tuple[dict, str]:
    out = capsys.readouterr()
    return json.loads(out.out), out.err


class TestTrust:
    def test_prints_store_json_and_install_line(self, script, installed, capsys):
        assert main([str(script), "--note", "deploy"]) == 0
        data, err = _emitted(capsys)
        entry = data[str(script.resolve())]
        assert entry["note"] == "deploy"
        assert entry["content_hash"].startswith("sha256:")
        assert "sudo install -o root -g wheel -m 644" in err
        assert str(tier2_5_trust.TRUST_STORE_PATH) in err

    def test_never_writes_the_store(self, script, installed, tmp_path, capsys):
        main([str(script)])
        assert not tier2_5_trust.TRUST_STORE_PATH.exists()

    def test_merges_with_installed_entries(self, script, dep, installed, capsys):
        main([str(dep)])
        first, _ = _emitted(capsys)
        installed(json.dumps(first))
        assert main([str(script)]) == 0
        data, _ = _emitted(capsys)
        assert set(data) == {str(dep.resolve()), str(script.resolve())}

    def test_with_pins_dependencies(self, script, dep, installed, capsys):
        assert main([str(script), "--with", str(dep), "--with", str(dep)]) == 0
        data, _ = _emitted(capsys)
        assert list(data[str(script.resolve())]["dependencies"]) == [str(dep.resolve())]

    def test_missing_file_fails_and_prints_no_json(self, tmp_path, installed, capsys):
        assert main([str(tmp_path / "nope.sh")]) == 1
        out = capsys.readouterr()
        assert out.out == ""
        assert "Error" in out.err

    def test_missing_dependency_fails(self, script, tmp_path, installed, capsys):
        assert main([str(script), "--with", str(tmp_path / "gone")]) == 1
        assert capsys.readouterr().out == ""

    def test_unprotected_installed_store_is_warned_about(self, script, installed, capsys):
        path = installed("{}")
        path.chmod(0o666)
        assert main([str(script)]) == 0
        _data, err = _emitted(capsys)
        assert "unprotected" in err

    def test_store_flag_reads_an_alternate_input(self, script, dep, tmp_path, installed, capsys):
        alt = tmp_path / "alt.json"
        main([str(dep)])
        alt.write_text(capsys.readouterr().out)
        assert main([str(script), "--store", str(alt)]) == 0
        data, _ = _emitted(capsys)
        assert str(dep.resolve()) in data
        assert json.loads(alt.read_text()).keys() == {str(dep.resolve())}  # untouched


class TestRevoke:
    def test_revoke_prints_store_without_entry(self, script, dep, installed, capsys):
        main([str(script)])
        installed(capsys.readouterr().out)
        assert main(["--revoke", str(script)]) == 0
        data, err = _emitted(capsys)
        assert data == {}
        assert "sudo install" in err

    def test_revoke_unknown_fails(self, script, installed, capsys):
        assert main(["--revoke", str(script)]) == 1
        assert capsys.readouterr().out == ""


class TestListVerify:
    def test_list_empty(self, installed, capsys):
        assert main(["--list"]) == 0
        assert "No trusted scripts" in capsys.readouterr().out

    def test_list_shows_entries_and_dependencies(self, script, dep, installed, capsys):
        main([str(script), "--with", str(dep), "--note", "n"])
        installed(capsys.readouterr().out)
        assert main(["--list"]) == 0
        out = capsys.readouterr().out
        assert str(script.resolve()) in out
        assert str(dep.resolve()) in out

    def test_verify_clean_and_drift(self, script, dep, installed, capsys):
        main([str(script), "--with", str(dep)])
        installed(capsys.readouterr().out)
        assert main(["--verify"]) == 0
        capsys.readouterr()
        dep.write_text("changed\n")
        assert main(["--verify"]) == 1
        err = capsys.readouterr().err
        assert "HASH CHANGED" in err
        assert str(dep.resolve()) in err


class TestParser:
    def test_list_shows_every_section(self, installed, capsys):
        rules = {"version": 1, "wasm_sha256": "ab" * 32, "note": "v1", "wasm": "QUJD" * 200}
        installed(json.dumps({"standing_rules": rules, "from_the_future": [1, 2]}))
        assert main(["--list"]) == 0
        out = capsys.readouterr().out
        assert "No trusted scripts" not in out
        assert "standing_rules" in out and "ab" * 32 in out and "from_the_future" in out
        assert "QUJD" * 200 not in out  # the module itself is summarised

    def test_list_never_prints_control_characters(self, script, installed, capsys):
        main([str(script), "--note", "fine\x1b[2K\rhidden\u202e\nfake: line"])
        installed(capsys.readouterr().out)
        assert main(["--list"]) == 0
        out = capsys.readouterr().out
        assert not any(c in out for c in "\x1b\r\u202e")
        assert "\\x1b[2K\\rhidden\\u202e\\nfake: line" in out

    def test_list_says_when_a_named_store_is_unreadable(self, tmp_path, installed, capsys):
        draft = tmp_path / "draft.json"
        draft.write_text("{oops")
        main(["--list", "--store", str(draft)])
        assert "trust_store_invalid" in capsys.readouterr().err

    def test_the_copy_that_is_reviewed_is_the_one_installed(self, script, installed, capsys):
        main([str(script)])
        steps = [s for s in capsys.readouterr().err.splitlines() if s.startswith("  ")]
        copy = next(i for i, s in enumerate(steps) if "<saved-file>" in s)
        review = next(i for i, s in enumerate(steps) if s.startswith("  /bin/cat -v"))
        place = next(
            i for i, s in enumerate(steps) if s.endswith('/trusted-scripts.json"') and i > review
        )
        assert copy < review < place
        incoming = '/incoming/trusted-scripts.json"'
        assert incoming in steps[copy] and incoming in steps[review] and incoming in steps[place]
        assert "<saved-file>" not in steps[place]

    def test_the_review_step_runs_the_root_owned_cli(self, script, installed, capsys):
        cli = tier2_5_trust.TRUST_STORE_PATH.parent / "runtime/current/bin/phlegyas-trust"
        cli.parent.mkdir(parents=True)
        cli.touch()
        main([str(script)])
        assert f'\n  "{cli}" --list --store "' in capsys.readouterr().err

    def test_without_a_runtime_the_review_step_uses_a_system_tool(self, script, installed, capsys):
        main([str(script)])
        err = capsys.readouterr().err
        assert "\n  /bin/cat -v " in err and "phlegyas-trust" not in err

    def test_actions_are_mutually_exclusive(self):
        with pytest.raises(SystemExit):
            build_parser().parse_args(["--list", "--verify"])

    def test_no_args_prints_help(self, installed, capsys):
        assert main([]) == 0
        assert "usage" in capsys.readouterr().out.lower()

    def test_no_pieces_checkpoint(self):
        import phlegyas.trust_cli as cli

        assert not hasattr(cli, "pieces_checkpoint")


class TestTrustBinary:
    def test_pins_a_binary_for_listed_subcommands(self, script, installed, capsys):
        argv = [str(script), "--subcommand", "audit", "--subcommand", "pr watch"]
        argv += ["--deny-flag", "pr watch:--on-merge", "--note", "v0.1.0"]
        assert main(argv) == 0
        data, err = _emitted(capsys)
        entry = data["binaries"][str(script.resolve())]
        assert entry["subcommands"] == [
            {"words": ["audit"]},
            {"words": ["pr", "watch"], "deny_flags": ["--on-merge"]},
        ]
        assert "for subcommands: audit, pr watch" in err

    def test_deny_flag_needs_a_listed_subcommand(self, script, installed, capsys):
        argv = [str(script), "--subcommand", "audit", "--deny-flag", "fix:--apply"]
        assert main(argv) == 1
        assert "fix" in capsys.readouterr().err

    def test_with_and_subcommand_do_not_mix(self, script, dep, installed, capsys):
        assert main([str(script), "--subcommand", "audit", "--with", str(dep)]) == 1

    def test_list_and_verify_show_binaries(self, script, installed, capsys):
        main([str(script), "--subcommand", "audit"])
        data, _ = _emitted(capsys)
        installed(json.dumps(data))
        assert main(["--list"]) == 0
        out = capsys.readouterr().out
        assert "Pinned binaries (1)" in out and "subcommand:  audit" in out
        assert main(["--verify"]) == 0
        assert "1 pinned binary" in capsys.readouterr().out
