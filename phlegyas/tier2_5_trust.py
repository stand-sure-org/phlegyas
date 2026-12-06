"""
Tier 2.5: script trust store.

A human trusts a script once; afterwards a command that runs it is approved
without Tier 3, as long as the script, and every dependency pinned with it,
still hashes to the recorded SHA-256.

Store format (``/Library/Application Support/Phlegyas/trusted-scripts.json``)::

    {
        "/abs/path/to/script.sh": {
            "content_hash": "sha256:<hex>",
            "approved_by": "human",
            "approved_at": "ISO8601",
            "note": "optional description",
            "dependencies": {"/abs/path/sourced.sh": "sha256:<hex>"}   # optional
        }
    }

Security rules:

- **The store is root-protected**, like ``policy.json`` (DESIGN §3.1). The file
  and its directory must be owned by root and not group/world-writable, and
  the file must not be a symlink. Anything else means an empty store. The
  guard runs as the user, so the file is installed 0644. This module never
  writes the store: ``phlegyas-trust`` prints the new contents, and the human
  installs them with sudo.
- **Only a single plain invocation matches**: an absolute or ``~/`` path to
  the script (optionally after ``/bin/bash`` or ``/bin/sh``) followed by
  arguments. Any chaining, pipe, redirect, background, subshell, command
  substitution or newline means no match, and normal evaluation applies.
  Rejection is conservative: an operator inside quotes also falls through.
- **The path must be canonical**: no symlink in any component and no ``..``.
  Otherwise an agent could symlink a trusted script next to files of its own
  choosing, which the script would then load as its siblings.
- **Hashes are checked on every call.** Non-regular files (FIFOs, devices)
  and files over ``MAX_HASHED_BYTES`` are never trusted, and reading them
  never blocks.
- Tier 1 runs first and is not bypassed. A trusted script is approved in
  blocking mode and under ``enforce`` too; that is the point of trusting it.

Residual risk: the script and its dependencies are usually user-writable. The
hash catches an edit made before the check, not one raced in between the
check and the shell running the file, and not code the script loads that was
not pinned (for example a binary it executes).
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import shlex
import stat
from collections.abc import Iterable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from phlegyas import policy as _policy

logger = logging.getLogger(__name__)

DEFAULT_TRUST_STORE_PATH = Path("/Library/Application Support/Phlegyas/trusted-scripts.json")
TRUST_STORE_PATH = DEFAULT_TRUST_STORE_PATH  # read at call time; tests repoint it
REQUIRED_UID = _policy.REQUIRED_UID

MAX_HASHED_BYTES = 1024 * 1024  # scripts and their dependencies
MAX_STORE_BYTES = 1024 * 1024

# Anywhere in the raw command: these run code or start a new command even
# inside double quotes, and shlex would hide a newline as whitespace.
_REJECT_ANYWHERE = ("\n", "\r", "\x00", "$(", "`")
_OPERATOR_CHARS = set("();<>|&")
# Characters that make the shell expand the script word into something else.
_EXPANDING = set("*?[]{}$\\~")
_SHELLS = ("/bin/bash", "/bin/sh")
_HASH_PREFIX = "sha256:"


class _NotRegular(Exception):
    pass


class _TooLarge(Exception):
    pass


def _hash_file(path: str) -> str:
    """SHA-256 of a regular file. Never blocks on FIFOs; caps the size."""
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise _NotRegular(path)
        if st.st_size > MAX_HASHED_BYTES:
            raise _TooLarge(path)
        digest = hashlib.sha256()
        remaining = MAX_HASHED_BYTES + 1
        while remaining > 0:
            chunk = os.read(fd, min(65536, remaining))
            if not chunk:
                break
            digest.update(chunk)
            remaining -= len(chunk)
        if remaining <= 0:
            raise _TooLarge(path)
        return _HASH_PREFIX + digest.hexdigest()
    finally:
        os.close(fd)


def _valid_hash(value: object) -> bool:
    return (
        isinstance(value, str)
        and value.startswith(_HASH_PREFIX)
        and len(value) == len(_HASH_PREFIX) + 64
    )


def _valid_entry(path: object, entry: object) -> bool:
    if not isinstance(path, str) or not path.startswith("/") or not isinstance(entry, dict):
        return False
    if not _valid_hash(entry.get("content_hash")):
        return False
    deps = entry.get("dependencies", {})
    return isinstance(deps, dict) and all(
        isinstance(p, str) and p.startswith("/") and _valid_hash(h) for p, h in deps.items()
    )


def invoked_script(command: object) -> str | None:
    """The absolute script path a command runs, if it is one plain invocation."""
    if not isinstance(command, str) or any(s in command for s in _REJECT_ANYWHERE):
        return None
    lexer = shlex.shlex(command, posix=True, punctuation_chars=True)
    lexer.whitespace_split = True
    try:
        tokens = list(lexer)
    except ValueError:  # unbalanced quotes
        return None
    if not tokens or any(t and set(t) <= _OPERATOR_CHARS for t in tokens):
        return None

    raw = command.strip()
    target = tokens[0]
    if target in _SHELLS:
        if len(tokens) < 2 or tokens[1].startswith("-"):
            return None
        target = tokens[1]
    elif raw.startswith("~/"):
        # Unquoted leading tilde: the shell expands it, so we do too.
        target = os.path.expanduser("~") + target[1:]

    if not target.startswith("/") or _EXPANDING & set(target):
        return None
    # The literal path must already be canonical: no symlink in any component,
    # no `..`/`.`/`//`. A script that finds its siblings via its own path
    # (dirname "$0") run through a planted symlink would load the link's
    # neighbours, not the files pinned with it.
    resolved = os.path.realpath(target)
    return resolved if resolved == target else None


class ScriptTrustStore:
    """Allowlist of scripts pinned by content hash (see module docstring)."""

    def __init__(self, store_path: Path | str | None = None, *, required_uid: int | None = None):
        self._data: dict[str, dict[str, Any]] = {}
        self.notes: tuple[str, ...] = ()
        if store_path is not None:
            self._load(Path(store_path), required_uid)

    # ------------------------------------------------------------------
    # Matching
    # ------------------------------------------------------------------

    def is_trusted(self, tool_name: str, input_data: dict[str, Any]) -> tuple[bool, str | None]:
        """(True, "trusted_script") or (False, reason-or-None).

        Reasons: ``file_missing:<p>``, ``hash_mismatch:<p>``,
        ``not_regular:<p>``, ``too_large:<p>``. None means not a trusted
        plain invocation at all.
        """
        if tool_name != "Bash" or not self._data:
            return False, None
        script = invoked_script(input_data.get("command"))
        if script is None:
            return False, None
        entry = self._data.get(script)
        if entry is None:
            return False, None

        pinned = {script: entry["content_hash"], **entry.get("dependencies", {})}
        for path, expected in pinned.items():
            problem = self._check(path, expected)
            if problem:
                logger.warning("Tier 2.5: %s", problem)
                return False, problem
        return True, "trusted_script"

    @staticmethod
    def _check(path: str, expected: str) -> str | None:
        try:
            actual = _hash_file(path)
        except FileNotFoundError:
            return f"file_missing:{path}"
        except _NotRegular:
            return f"not_regular:{path}"
        except _TooLarge:
            return f"too_large:{path}"
        except OSError as exc:
            return f"unreadable:{path}:{exc.strerror}"
        return None if actual == expected else f"hash_mismatch:{path}"

    # ------------------------------------------------------------------
    # Editing (in memory only)
    # ------------------------------------------------------------------

    def trust(self, path: str, note: str = "", dependencies: Iterable[str] = ()) -> dict[str, Any]:
        """Pin a script (and its dependencies) in memory. Never writes to disk.

        Raises FileNotFoundError for a missing file, ValueError for a
        non-regular or oversized one.
        """
        resolved = os.path.realpath(path)
        entry: dict[str, Any] = {
            "content_hash": self._hash_for_trust(resolved),
            "approved_by": "human",
            "approved_at": datetime.now(UTC).isoformat(),
            "note": note,
        }
        deps = {os.path.realpath(d): None for d in dependencies}
        if deps:
            entry["dependencies"] = {d: self._hash_for_trust(d) for d in deps}
        self._data[resolved] = entry
        return entry

    @staticmethod
    def _hash_for_trust(path: str) -> str:
        if not os.path.exists(path):
            raise FileNotFoundError(f"Not found: {path}")
        try:
            return _hash_file(path)
        except _NotRegular as exc:
            raise ValueError(f"Not a regular file: {path}") from exc
        except _TooLarge as exc:
            raise ValueError(f"Larger than {MAX_HASHED_BYTES} bytes: {path}") from exc

    def revoke(self, path: str) -> bool:
        for key in (os.path.realpath(path), path):
            if key in self._data:
                del self._data[key]
                return True
        return False

    def list_trusted(self) -> dict[str, dict[str, Any]]:
        return json.loads(json.dumps(self._data))

    def verify(self) -> list[dict[str, str]]:
        """Every pinned file whose hash no longer matches (empty when clean)."""
        problems: list[dict[str, str]] = []
        for script, entry in self._data.items():
            pinned = {script: entry["content_hash"], **entry.get("dependencies", {})}
            for path, expected in pinned.items():
                problem = self._check(path, expected)
                if problem:
                    issue = problem.split(":", 1)[0]
                    item = {"path": path, "issue": issue, "stored_hash": expected}
                    if issue == "hash_mismatch":
                        item["current_hash"] = _hash_file(path)
                    if path != script:
                        item["dependency_of"] = script
                    problems.append(item)
        return problems

    def to_json(self) -> str:
        return json.dumps(self._data, indent=2, sort_keys=True) + "\n"

    # ------------------------------------------------------------------
    # Loading
    # ------------------------------------------------------------------

    def _load(self, path: Path, required_uid: int | None) -> None:
        try:
            if not os.path.lexists(path):
                return
            if required_uid is not None:
                problem = _policy.check_owner_and_mode(
                    path, required_uid, "file"
                ) or _policy.check_owner_and_mode(path.parent, required_uid, "directory")
                if problem:
                    self.notes = (f"trust_store_unprotected: {problem}",)
                    logger.warning("Trust store ignored: %s", problem)
                    return
            fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_STORE_BYTES:
                    self.notes = (f"trust_store_invalid: {path} is not a small regular file",)
                    return
                raw = json.loads(os.read(fd, MAX_STORE_BYTES + 1).decode("utf-8"))
            finally:
                os.close(fd)
        except (OSError, ValueError) as exc:
            self.notes = (f"trust_store_invalid: {path}: {exc}",)
            logger.warning("Trust store ignored: %s", exc)
            return

        if not isinstance(raw, dict):
            self.notes = (f"trust_store_invalid: {path}: not a JSON object",)
            return
        for script, entry in raw.items():
            if _valid_entry(script, entry):
                self._data[script] = entry
            else:
                logger.warning("Trust store entry dropped: %r", script)


def load_trust_store() -> ScriptTrustStore:
    """The installed, root-protected store (empty if absent or unprotected)."""
    return ScriptTrustStore(TRUST_STORE_PATH, required_uid=REQUIRED_UID)
