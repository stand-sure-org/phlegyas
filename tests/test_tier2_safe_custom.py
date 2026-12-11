"""
Tests for Tier 2 user-configurable safe patterns (SafePatternStore + integration).

Tests SafePatternStore loading/validation and SafeOperationDetector merging behavior.
"""

import json
import os
import re
import stat

import pytest

from phlegyas import tier2_safe
from phlegyas.tier2_safe import SafeOperationDetector, SafePatternStore


@pytest.fixture(autouse=True)
def store_owned_by_test_user(monkeypatch):
    """These files are written by the test user; treat that user as the owner
    the store requires (root when deployed, see test_tier2_write_scope.py)."""
    monkeypatch.setattr(tier2_safe, "SAFE_PATTERNS_REQUIRED_UID", os.getuid())


# ---------------------------------------------------------------------------
# SafePatternStore tests
# ---------------------------------------------------------------------------


class TestSafePatternStore:
    """Test suite for SafePatternStore file loading and validation."""

    def test_loads_valid_json(self, tmp_path):
        """Should load a well-formed safe-patterns.json."""
        store_file = tmp_path / "safe-patterns.json"
        store_file.write_text(
            json.dumps(
                {
                    "version": 1,
                    "patterns": {
                        "safe_bash": [
                            {
                                "regex": r"^make\s+",
                                "category": "build command",
                                "description": "GNU make",
                            }
                        ],
                        "safe_tools": ["mcp__custom__read"],
                        "safe_write_dirs": ["/opt/outputs/"],
                        "sensitive_files": ["config/prod.yaml"],
                    },
                }
            )
        )
        store = SafePatternStore(store_path=store_file)

        assert len(store.bash_patterns) == 1
        assert store.bash_patterns[0][1] == "build command"
        assert "mcp__custom__read" in store.tool_names
        assert "/opt/outputs/" in store.write_dirs
        assert "config/prod.yaml" in store.sensitive_files

    def test_empty_on_missing_file(self, tmp_path):
        """Should return empty patterns when file doesn't exist."""
        store = SafePatternStore(store_path=tmp_path / "nonexistent.json")

        assert store.bash_patterns == []
        assert store.tool_names == set()
        assert store.write_dirs == []
        assert store.sensitive_files == []

    def test_empty_on_malformed_json(self, tmp_path):
        """Should return empty patterns for invalid JSON."""
        store_file = tmp_path / "safe-patterns.json"
        store_file.write_text("{not valid json!!!")
        store = SafePatternStore(store_path=store_file)

        assert store.bash_patterns == []
        assert store.tool_names == set()

    def test_empty_on_bad_schema_missing_version(self, tmp_path):
        """Should return empty patterns when version key is missing."""
        store_file = tmp_path / "safe-patterns.json"
        store_file.write_text(json.dumps({"patterns": {}}))
        store = SafePatternStore(store_path=store_file)

        assert store.bash_patterns == []

    def test_empty_on_bad_schema_wrong_version(self, tmp_path):
        """Should return empty patterns when version != 1."""
        store_file = tmp_path / "safe-patterns.json"
        store_file.write_text(json.dumps({"version": 99, "patterns": {}}))
        store = SafePatternStore(store_path=store_file)

        assert store.bash_patterns == []

    def test_compiles_regex(self, tmp_path):
        """Should compile regex strings into re.Pattern objects."""
        store_file = tmp_path / "safe-patterns.json"
        store_file.write_text(
            json.dumps(
                {
                    "version": 1,
                    "patterns": {
                        "safe_bash": [
                            {"regex": r"^make\s+", "category": "build", "description": "make"}
                        ]
                    },
                }
            )
        )
        store = SafePatternStore(store_path=store_file)

        compiled, category = store.bash_patterns[0]
        assert isinstance(compiled, re.Pattern)
        assert compiled.search("make build")

    def test_compiles_regex_with_flags(self, tmp_path):
        """Should compile regex with user-specified flags (e.g. IGNORECASE)."""
        store_file = tmp_path / "safe-patterns.json"
        store_file.write_text(
            json.dumps(
                {
                    "version": 1,
                    "patterns": {
                        "safe_bash": [
                            {
                                "regex": r"^Make\s+",
                                "category": "build",
                                "description": "make",
                                "flags": ["IGNORECASE"],
                            }
                        ]
                    },
                }
            )
        )
        store = SafePatternStore(store_path=store_file)

        compiled, _ = store.bash_patterns[0]
        assert compiled.search("make all")  # lowercase should match with IGNORECASE

    def test_skips_invalid_regex(self, tmp_path):
        """Should skip entries with invalid regex and still load the rest."""
        store_file = tmp_path / "safe-patterns.json"
        store_file.write_text(
            json.dumps(
                {
                    "version": 1,
                    "patterns": {
                        "safe_bash": [
                            {"regex": r"[invalid", "category": "bad", "description": "bad regex"},
                            {"regex": r"^make\s+", "category": "build", "description": "make"},
                        ]
                    },
                }
            )
        )
        store = SafePatternStore(store_path=store_file)

        assert len(store.bash_patterns) == 1
        assert store.bash_patterns[0][1] == "build"

    def test_custom_store_path(self, tmp_path):
        """Should use the provided store_path."""
        custom = tmp_path / "custom" / "patterns.json"
        custom.parent.mkdir(parents=True)
        custom.write_text(
            json.dumps(
                {
                    "version": 1,
                    "patterns": {
                        "safe_tools": ["CustomTool"],
                    },
                }
            )
        )
        store = SafePatternStore(store_path=custom)

        assert "CustomTool" in store.tool_names

    def test_default_paths(self):
        """The store lives beside policy.json; ~/.claude is the legacy copy."""
        from pathlib import Path

        assert tier2_safe.DEFAULT_SAFE_PATTERNS_PATH == Path(
            "/Library/Application Support/Phlegyas/safe-patterns.json"
        )
        assert tier2_safe.DEFAULT_LEGACY_SAFE_PATTERNS_PATH == (
            Path.home() / ".claude" / "safe-patterns.json"
        )

    def test_missing_patterns_key_gives_empty(self, tmp_path):
        """Should handle version=1 with missing patterns key gracefully."""
        store_file = tmp_path / "safe-patterns.json"
        store_file.write_text(json.dumps({"version": 1}))
        store = SafePatternStore(store_path=store_file)

        assert store.bash_patterns == []
        assert store.tool_names == set()

    def test_unrecognized_flag_name_warns_and_continues(self, tmp_path):
        """Should warn on unrecognized flag names and still load the pattern."""
        store_file = tmp_path / "safe-patterns.json"
        store_file.write_text(
            json.dumps(
                {
                    "version": 1,
                    "patterns": {
                        "safe_bash": [
                            {
                                "regex": r"^make\s+",
                                "category": "build",
                                "description": "make",
                                "flags": ["BOGUS_FLAG", "IGNORECASE"],
                            }
                        ]
                    },
                }
            )
        )
        store = SafePatternStore(store_path=store_file)

        # Pattern should still be loaded (BOGUS_FLAG skipped, IGNORECASE applied)
        assert len(store.bash_patterns) == 1
        compiled, _ = store.bash_patterns[0]
        assert compiled.search("MAKE all")  # IGNORECASE should be active

    def test_non_integer_re_attribute_as_flag_no_crash(self, tmp_path):
        """Should not crash when flag name maps to a non-integer re attribute (e.g. 'error')."""
        store_file = tmp_path / "safe-patterns.json"
        store_file.write_text(
            json.dumps(
                {
                    "version": 1,
                    "patterns": {
                        "safe_bash": [
                            {
                                "regex": r"^make\s+",
                                "category": "build",
                                "description": "make",
                                "flags": ["error"],
                            }
                        ]
                    },
                }
            )
        )
        store = SafePatternStore(store_path=store_file)

        # "error" is not in the allowlist, so it's skipped; pattern still loads
        assert len(store.bash_patterns) == 1


# ---------------------------------------------------------------------------
# SafeOperationDetector with user patterns tests
# ---------------------------------------------------------------------------


class TestSafeOperationDetectorWithUserPatterns:
    """Test SafeOperationDetector merging user patterns on top of builtins."""

    def _make_store(self, tmp_path, patterns_dict):
        """Helper: create a SafePatternStore from a patterns dict."""
        store_file = tmp_path / "safe-patterns.json"
        store_file.write_text(json.dumps({"version": 1, "patterns": patterns_dict}))
        return SafePatternStore(store_path=store_file)

    def test_user_bash_pattern_works(self, tmp_path):
        """User-defined bash patterns should approve matching commands."""
        store = self._make_store(
            tmp_path,
            {
                "safe_bash": [
                    {"regex": r"^make\s+", "category": "build command", "description": "make"}
                ]
            },
        )
        detector = SafeOperationDetector(user_store=store)

        is_safe, category = detector.is_safe("Bash", {"command": "make build"})
        assert is_safe is True
        assert "build command" in category

    def test_user_tool_name_works(self, tmp_path):
        """User-defined tool names should be approved."""
        store = self._make_store(tmp_path, {"safe_tools": ["mcp__custom__reader"]})
        detector = SafeOperationDetector(user_store=store)

        is_safe, category = detector.is_safe("mcp__custom__reader", {"query": "test"})
        assert is_safe is True
        assert "read-only tool" in category

    def test_user_write_dir_works(self, tmp_path):
        """User-defined write dirs should approve writes to those paths."""
        store = self._make_store(tmp_path, {"safe_write_dirs": ["/opt/outputs/"]})
        detector = SafeOperationDetector(user_store=store)

        is_safe, category = detector.is_safe("Write", {"file_path": "/opt/outputs/report.txt"})
        assert is_safe is True
        assert "safe directory" in category

    def test_user_sensitive_file_blocks_write(self, tmp_path):
        """User-defined sensitive files should block writes."""
        store = self._make_store(tmp_path, {"sensitive_files": ["config/prod.yaml"]})
        detector = SafeOperationDetector(user_store=store)

        # Relative path with sensitive pattern should be blocked
        is_safe, _ = detector.is_safe("Write", {"file_path": "config/prod.yaml"})
        assert is_safe is False

    def test_user_sensitive_file_blocks_edit(self, tmp_path):
        """User-defined sensitive files should block edits."""
        store = self._make_store(tmp_path, {"sensitive_files": ["config/prod.yaml"]})
        detector = SafeOperationDetector(user_store=store)

        is_safe, _ = detector.is_safe("Edit", {"file_path": "config/prod.yaml"})
        assert is_safe is False

    def test_builtins_still_work_with_user_store(self, tmp_path):
        """Built-in patterns should still work when a user store is provided."""
        store = self._make_store(tmp_path, {"safe_bash": []})
        detector = SafeOperationDetector(user_store=store)

        # Built-in git pattern
        is_safe, category = detector.is_safe("Bash", {"command": "git status"})
        assert is_safe is True
        assert "safe git operation" in category

        # Built-in read-only tool
        is_safe, category = detector.is_safe("Read", {"file_path": "test.py"})
        assert is_safe is True
        assert "read-only tool" in category

    def test_augment_not_replace(self, tmp_path):
        """User patterns should augment built-in patterns, not replace them."""
        store = self._make_store(
            tmp_path,
            {
                "safe_bash": [
                    {"regex": r"^make\s+", "category": "build command", "description": "make"}
                ],
                "safe_tools": ["mcp__custom__reader"],
            },
        )
        detector = SafeOperationDetector(user_store=store)

        # User pattern works
        is_safe, _ = detector.is_safe("Bash", {"command": "make all"})
        assert is_safe is True

        # Built-in git pattern ALSO works
        is_safe, _ = detector.is_safe("Bash", {"command": "git status"})
        assert is_safe is True

        # Built-in Read tool ALSO works
        is_safe, _ = detector.is_safe("Read", {"file_path": "x.py"})
        assert is_safe is True

        # User tool name works
        is_safe, _ = detector.is_safe("mcp__custom__reader", {})
        assert is_safe is True

    def test_no_user_store_equals_original_behavior(self):
        """Default construction (no user_store) should behave identically."""
        detector = SafeOperationDetector()

        # Should still approve builtins
        is_safe, category = detector.is_safe("Bash", {"command": "git status"})
        assert is_safe is True

        # Should still reject unknown
        is_safe, _ = detector.is_safe("Bash", {"command": "rm -rf /"})
        assert is_safe is False

    def test_user_bash_pattern_checked_after_builtins(self, tmp_path):
        """User bash patterns are checked in addition to builtin categories."""
        store = self._make_store(
            tmp_path,
            {
                "safe_bash": [
                    {
                        "regex": r"^terraform\s+plan",
                        "category": "infra preview",
                        "description": "tf plan",
                    }
                ]
            },
        )
        detector = SafeOperationDetector(user_store=store)

        # User pattern
        is_safe, category = detector.is_safe("Bash", {"command": "terraform plan"})
        assert is_safe is True
        assert "infra preview" in category

        # Command NOT in any pattern
        is_safe, _ = detector.is_safe("Bash", {"command": "terraform apply"})
        assert is_safe is False

    def test_write_to_package_lock_is_denied(self):
        """Write to package-lock.json (relative path) should be denied as sensitive."""
        detector = SafeOperationDetector()

        is_safe, _ = detector.is_safe("Write", {"file_path": "package-lock.json"})
        assert is_safe is False


# ---------------------------------------------------------------------------
# Store location: /Library/Application Support/Phlegyas (DESIGN §17)
# ---------------------------------------------------------------------------

LOOSE = {
    "version": 1,
    "patterns": {
        "safe_bash": [{"regex": r"^make\s+build$", "category": "build"}],
        "safe_tools": ["mcp__custom__read"],
        "safe_write_dirs": ["/opt/outputs/"],
        "sensitive_files": ["prod.yaml"],
    },
}


def _write(path, data=LOOSE):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data))
    os.chmod(path, 0o644)
    return path


@pytest.fixture
def locations(tmp_path, monkeypatch):
    """Point both default paths into tmp; returns (store dir, legacy file)."""
    store_dir = tmp_path / "Phlegyas"
    store_dir.mkdir(mode=0o755)
    os.chmod(store_dir, 0o755)
    legacy = tmp_path / "home" / ".claude" / "safe-patterns.json"
    monkeypatch.setattr(tier2_safe, "SAFE_PATTERNS_PATH", store_dir / "safe-patterns.json")
    monkeypatch.setattr(tier2_safe, "LEGACY_SAFE_PATTERNS_PATH", legacy)
    return store_dir, legacy


class TestStoreLocation:
    def test_new_path_loosens(self, locations):
        store_dir, _ = locations
        _write(store_dir / "safe-patterns.json")
        store = SafePatternStore()
        assert [c for _, c in store.bash_patterns] == ["build"]
        assert store.tool_names == {"mcp__custom__read"}
        assert store.write_dirs == ["/opt/outputs/"]
        assert store.sensitive_files == ["prod.yaml"]
        assert store.notes == ()

    @pytest.mark.parametrize("mode", [0o775, 0o757])
    def test_writable_directory_only_tightens(self, locations, mode):
        """A root-owned file in a writable directory can be swapped by rename."""
        store_dir, _ = locations
        _write(store_dir / "safe-patterns.json")
        os.chmod(store_dir, mode)
        store = SafePatternStore()
        assert store.bash_patterns == []
        assert store.tool_names == set()
        assert store.write_dirs == []
        assert store.sensitive_files == ["prod.yaml"]
        assert any("directory" in n for n in store.notes)

    def test_directory_owned_by_someone_else_only_tightens(self, locations, monkeypatch):
        store_dir, _ = locations
        _write(store_dir / "safe-patterns.json")
        real_fstat = os.fstat

        class _St:
            def __init__(self, st):
                self._st = st

            def __getattr__(self, name):
                if name == "st_uid":
                    return os.getuid() + 1
                return getattr(self._st, name)

        def fake_fstat(fd):
            st = real_fstat(fd)
            return _St(st) if stat.S_ISDIR(st.st_mode) else st

        monkeypatch.setattr(os, "fstat", fake_fstat)
        store = SafePatternStore()
        assert store.bash_patterns == []
        assert store.sensitive_files == ["prod.yaml"]

    def test_symlink_at_new_path_only_tightens(self, locations, tmp_path):
        store_dir, _ = locations
        real = _write(tmp_path / "elsewhere" / "sp.json")
        (store_dir / "safe-patterns.json").symlink_to(real)
        store = SafePatternStore()
        assert store.bash_patterns == []
        assert store.sensitive_files == ["prod.yaml"]

    def test_hard_link_at_new_path_only_tightens(self, locations):
        store_dir, _ = locations
        real = _write(store_dir / "old.json")
        os.link(real, store_dir / "safe-patterns.json")
        store = SafePatternStore()
        assert store.bash_patterns == []
        assert store.sensitive_files == ["prod.yaml"]

    def test_legacy_file_never_loosens_even_when_owned(self, locations):
        """The old ~/.claude copy only tightens, whoever owns it, and says so."""
        _, legacy = locations
        _write(legacy)
        store = SafePatternStore()
        assert store.bash_patterns == []
        assert store.tool_names == set()
        assert store.write_dirs == []
        assert store.sensitive_files == ["prod.yaml"]
        assert any("safe_patterns_legacy" in n for n in store.notes)

    def test_legacy_without_loosening_keys_is_quiet(self, locations):
        _, legacy = locations
        _write(legacy, {"version": 1, "patterns": {"sensitive_files": ["a.yaml"]}})
        store = SafePatternStore()
        assert store.sensitive_files == ["a.yaml"]
        assert store.notes == ()

    def test_sensitive_files_from_both_are_unioned(self, locations):
        store_dir, legacy = locations
        _write(store_dir / "safe-patterns.json")
        _write(legacy, {"version": 1, "patterns": {"sensitive_files": ["a.yaml", "prod.yaml"]}})
        store = SafePatternStore()
        assert [c for _, c in store.bash_patterns] == ["build"]
        assert store.sensitive_files == ["prod.yaml", "a.yaml"]

    def test_explicit_store_path_skips_legacy(self, locations, tmp_path):
        _, legacy = locations
        _write(legacy, {"version": 1, "patterns": {"sensitive_files": ["a.yaml"]}})
        store = SafePatternStore(store_path=tmp_path / "missing.json")
        assert store.sensitive_files == []

    def test_legacy_loosening_does_not_reach_detector(self, locations):
        _, legacy = locations
        _write(legacy)
        detector = SafeOperationDetector(user_store=SafePatternStore(), project_root="/tmp")
        assert not detector.is_safe("Bash", {"command": "make build"})[0]
        assert not detector.is_safe("mcp__custom__read", {})[0]

    def test_agy_still_sees_legacy_sensitive_files(self, locations, tmp_path):
        from phlegyas import agy_guard

        _, legacy = locations
        _write(legacy, {"version": 1, "patterns": {"sensitive_files": ["prod.yaml"]}})
        assert agy_guard._names_secret(
            "read_file", {"file_path": str(tmp_path / "prod.yaml")}, str(tmp_path)
        )


class TestGuardLogsStoreNotes:
    def test_legacy_note_reaches_guard_log(self, locations, tmp_path):
        import io

        from phlegyas import guard
        from phlegyas.policy import DEFAULT_POLICY

        _, legacy = locations
        _write(legacy)
        home = tmp_path / "h"
        home.mkdir()
        raw = json.dumps({"tool_name": "Bash", "tool_input": {"command": "pwd"}})
        assert (
            guard.main(stdin=io.StringIO(raw), env={"HOME": str(home)}, policy=DEFAULT_POLICY) == 0
        )
        log = home / "Library/Logs/phlegyas/guard.jsonl"
        (rec,) = [json.loads(line) for line in log.read_text().splitlines()]
        assert rec["decision"] == "allow"
        assert "safe_patterns_legacy" in rec["notes"]

    def test_no_notes_field_without_notes(self, locations, tmp_path):
        import io

        from phlegyas import guard
        from phlegyas.policy import DEFAULT_POLICY

        home = tmp_path / "h"
        home.mkdir()
        raw = json.dumps({"tool_name": "Bash", "tool_input": {"command": "pwd"}})
        guard.main(stdin=io.StringIO(raw), env={"HOME": str(home)}, policy=DEFAULT_POLICY)
        log = home / "Library/Logs/phlegyas/guard.jsonl"
        (rec,) = [json.loads(line) for line in log.read_text().splitlines()]
        assert "notes" not in rec


# ---------------------------------------------------------------------------
# Malformed stores never raise and never drop the other file's rules
# (gemini review of #52)
# ---------------------------------------------------------------------------

ROOT_SENSITIVE = {"version": 1, "patterns": {"sensitive_files": ["corp_vault.db"]}}


class TestMalformedStores:
    @pytest.mark.parametrize("bad", [None, 123, True, {"a": 1}])
    @pytest.mark.parametrize(
        "key", ["sensitive_files", "safe_bash", "safe_tools", "safe_write_dirs"]
    )
    def test_non_list_legacy_value_keeps_root_rules(self, locations, key, bad):
        store_dir, legacy = locations
        _write(store_dir / "safe-patterns.json", ROOT_SENSITIVE)
        _write(legacy, {"version": 1, "patterns": {key: bad}})
        store = SafePatternStore()
        assert store.sensitive_files == ["corp_vault.db"]

    @pytest.mark.parametrize(
        "key", ["sensitive_files", "safe_bash", "safe_tools", "safe_write_dirs"]
    )
    def test_non_list_value_in_root_store_does_not_raise(self, locations, key):
        store_dir, _ = locations
        _write(store_dir / "safe-patterns.json", {"version": 1, "patterns": {key: None}})
        SafePatternStore()

    def test_string_value_is_not_iterated_by_character(self, locations):
        _, legacy = locations
        _write(legacy, {"version": 1, "patterns": {"sensitive_files": "abc"}})
        assert SafePatternStore().sensitive_files == []

    @pytest.mark.parametrize("empty", ["", "   "])
    def test_blank_sensitive_entry_is_skipped(self, locations, empty):
        _, legacy = locations
        _write(legacy, {"version": 1, "patterns": {"sensitive_files": [empty, "a.yaml"]}})
        store = SafePatternStore()
        assert store.sensitive_files == ["a.yaml"]
        detector = SafeOperationDetector(user_store=store, project_root="/tmp")
        assert detector.is_safe("Write", {"file_path": "/tmp/app.py"})[0]

    def test_unexpected_error_in_one_file_keeps_the_other(self, locations, monkeypatch):
        store_dir, legacy = locations
        _write(store_dir / "safe-patterns.json", ROOT_SENSITIVE)
        _write(legacy, {"version": 1, "patterns": {"sensitive_files": ["a.yaml"]}})
        real = SafePatternStore._read

        def boom(path):
            if path == legacy:
                raise RuntimeError("boom")
            return real(path)

        monkeypatch.setattr(SafePatternStore, "_read", staticmethod(boom))
        store = SafePatternStore()
        assert store.sensitive_files == ["corp_vault.db"]
        assert any("safe_patterns_invalid" in n for n in store.notes)

    def test_agy_keeps_root_sensitive_files_with_poisoned_legacy(self, locations, tmp_path):
        from phlegyas import agy_guard

        store_dir, legacy = locations
        _write(store_dir / "safe-patterns.json", ROOT_SENSITIVE)
        _write(legacy, {"version": 1, "patterns": {"sensitive_files": None}})
        assert agy_guard._names_secret(
            "read_file", {"file_path": str(tmp_path / "corp_vault.db")}, str(tmp_path)
        )

    def test_file_grown_past_limit_after_fstat_is_ignored(self, locations, monkeypatch):
        store_dir, _ = locations
        _write(store_dir / "safe-patterns.json", ROOT_SENSITIVE)
        monkeypatch.setattr(tier2_safe, "MAX_SAFE_PATTERNS_BYTES", 10)
        real_fstat = os.fstat

        class _Small:
            def __init__(self, st):
                self._st = st

            def __getattr__(self, name):
                return 1 if name == "st_size" else getattr(self._st, name)

        monkeypatch.setattr(os, "fstat", lambda fd: _Small(real_fstat(fd)))
        assert SafePatternStore().sensitive_files == []

    def test_store_opened_relative_to_checked_directory(self, locations, monkeypatch):
        """The directory checked is the one the file is opened in (no rename window)."""
        store_dir, _ = locations
        _write(store_dir / "safe-patterns.json")
        seen = []
        real_open = os.open

        def spy(path, flags, *a, **kw):
            seen.append(kw.get("dir_fd"))
            return real_open(path, flags, *a, **kw)

        monkeypatch.setattr(os, "open", spy)
        store = SafePatternStore(legacy_path=store_dir / "missing.json")
        assert [c for _, c in store.bash_patterns] == ["build"]
        assert any(fd is not None for fd in seen)
