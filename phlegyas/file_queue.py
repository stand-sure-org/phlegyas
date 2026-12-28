"""
File-based queue for pending approval requests.

Writes pending approvals as JSON files to ~/.claude/pending-approvals/
so that external processes (Pharos, scripts, Cygnus supervisor) can
observe and act on them without MCP access.
"""

import fcntl
import json
import logging
import os
import re
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from phlegyas.risk import display_category
from phlegyas.sanitize import sanitize_value as _sanitize_value

logger = logging.getLogger(__name__)

DEFAULT_QUEUE_DIR = Path.home() / ".claude" / "pending-approvals"


@contextmanager
def answering(folder: Path) -> Iterator[None]:
    """Hold the queue folder's lock while checking that a request is open and answering it.

    Without it, two answers could both see "pending" and the later one would win. The lock
    is on the folder, so no lock file is left behind. Raises OSError after two seconds.
    """
    fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
    try:
        deadline = time.monotonic() + 2
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() > deadline:
                    raise
                time.sleep(0.01)
        yield
    finally:
        os.close(fd)  # also releases the lock


# An id names a file in the queue folder, so it can't hold a separator or a dot.
_REQUEST_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,127}")


def _str_or_none(value: Any) -> str | None:
    return None if value is None else str(value)


class FileQueueWriter:
    """
    Writes pending approval requests to ~/.claude/pending-approvals/ as JSON files.

    All public methods swallow exceptions and log warnings — the file queue
    must never disrupt the MCP response path.
    """

    DEFAULT_QUEUE_DIR = DEFAULT_QUEUE_DIR

    def __init__(self, queue_dir: Path | None = None, resolve_ttl: int | None = None):
        self.queue_dir = queue_dir if queue_dir is not None else self.DEFAULT_QUEUE_DIR
        if resolve_ttl is not None:
            self.resolve_ttl = resolve_ttl
        else:
            try:
                self.resolve_ttl = int(os.getenv("PHLEGYAS_QUEUE_RESOLVE_TTL_SECONDS", "300"))
            except ValueError:
                logger.warning("Invalid PHLEGYAS_QUEUE_RESOLVE_TTL_SECONDS, using default 300")
                self.resolve_ttl = 300

    def write_pending(
        self,
        pending: Any,
        input_summary: str,
        *,
        supervisor_id: str | None = None,
        source: str | None = None,
        operation_fields: dict[str, Any] | None = None,
        context: dict[str, Any] | None = None,
    ) -> Path | None:
        """
        Write pending approval to a JSON file atomically.

        Returns the path to the written file, or None on failure.

        When *supervisor_id* or *source* are provided the file is written
        with ``schema_version: 2``; otherwise it stays at version 1 for
        backward compatibility. *operation_fields* (``operation``,
        ``operation_c14n``, ``op_hash``, computed by the caller and kept in
        its memory) make it a version 3 record (DESIGN section 5.1). The v2
        fields stay, because existing readers use them. *context* (cwd,
        entrypoint, judged_as, ...) is for readers judging the call; no
        signature covers it.
        """
        try:
            self._ensure_dir()

            has_v2_fields = supervisor_id is not None or source is not None
            version = 3 if operation_fields else 2 if has_v2_fields else 1

            data = {
                "schema_version": version,
                "request_id": pending.request_id,
                "tool_name": pending.tool_name,
                "input_summary": input_summary,
                "reason": pending.reason,
                "confidence": pending.confidence,
                "category": _str_or_none(getattr(pending, "category", None)),
                "category_source": str(getattr(pending, "category_source", None) or "none"),
                "display_category": display_category(
                    getattr(pending, "category", None),
                    getattr(pending, "category_source", None),
                ),
                "workflow_id": pending.workflow_id,
                "agent_id": pending.agent_id,
                "created_at": pending.created_at.isoformat(),
                "expires_at": pending.expires_at.isoformat(),
                "status": "pending",
            }

            if operation_fields:
                for key in ("operation", "operation_c14n", "op_hash"):
                    data[key] = operation_fields[key]
            if supervisor_id is not None:
                data["supervisor_id"] = supervisor_id
            if source is not None:
                data["source"] = source
            if context:
                data["context"] = context

            final_path = self.queue_dir / f"{pending.request_id}.json"
            tmp_path = self.queue_dir / f"{pending.request_id}.json.tmp"

            # Atomic write: chmod tmp before rename to avoid brief
            # window where file has umask-default permissions
            # Created 0600: v3 records hold the full operation.
            fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w") as f:
                json.dump(data, f, indent=2)

            os.chmod(str(tmp_path), 0o600)
            os.rename(str(tmp_path), str(final_path))

            logger.info(f"Wrote pending approval file: {final_path}")
            return final_path

        except Exception as e:
            logger.warning(f"Failed to write pending approval file: {e}")
            # Clean up tmp file if it exists
            try:
                tmp_candidate = self.queue_dir / f"{pending.request_id}.json.tmp"
                if tmp_candidate.exists():
                    tmp_candidate.unlink()
            except Exception as cleanup_err:
                logger.warning(f"Failed to clean up temp file: {cleanup_err}")
            return None

    def _path(self, request_id: Any) -> Path | None:
        """The request's file, or None for an id that isn't a plain name (it may be a path)."""
        if not isinstance(request_id, str) or not _REQUEST_ID.fullmatch(request_id):
            logger.warning("Refused an approval request id that is not a plain name")
            return None
        return self.queue_dir / f"{request_id}.json"

    def read_pending(self, request_id: str) -> dict | None:
        """
        Read a pending approval file and return its parsed contents.

        Returns None if the file does not exist, contains invalid JSON, is another
        request's, is already decided, or cannot be read (e.g. mid-write race).
        """
        try:
            file_path = self._path(request_id)
            if file_path is None or not file_path.exists():
                return None
            data = json.loads(file_path.read_text())
            if not isinstance(data, dict) or data.get("request_id") != request_id:
                logger.warning(f"Approval file {request_id} is not for that request")
                return None
            if data.get("status") != "pending":
                return None  # a decided file stays for a while; it can't be decided again
            return data
        except (ValueError, OSError) as e:
            logger.warning(f"Failed to read pending approval file {request_id}: {e}")
            return None

    def resolve(self, request_id: str, resolution: str, decided_by: str) -> bool:
        """
        Update the file's status to resolved and schedule deletion.

        Returns False, and changes nothing, if there is no file or it is already decided.
        """
        try:
            file_path = self._path(request_id)
            if file_path is None or not file_path.exists():
                logger.warning(f"Cannot resolve: no file for {request_id}")
                return False
            with answering(self.queue_dir):
                data = self.read_pending(request_id)
                if data is None:
                    logger.warning(f"Cannot resolve: {request_id} is already decided")
                    return False

                data["status"] = resolution
                data["decided_by"] = decided_by
                data["decided_at"] = datetime.now(UTC).isoformat()

                # Atomic update: chmod tmp before rename (same as write_pending)
                tmp_path = self.queue_dir / f"{request_id}.json.tmp"
                with open(tmp_path, "w") as f:
                    json.dump(data, f, indent=2)
                os.chmod(str(tmp_path), 0o600)
                os.rename(str(tmp_path), str(file_path))

            logger.info(f"Resolved approval file: {request_id} -> {resolution}")

            # Schedule deletion after configurable TTL (default 300s)
            # to give external watchers (Cygnus/Pharos) time to observe resolution
            self.delete_after(request_id, delay_seconds=self.resolve_ttl)
            return True

        except Exception as e:
            logger.warning(f"Failed to resolve approval file {request_id}: {e}")
            return False

    def delete_after(self, request_id: str, delay_seconds: int = 300) -> None:
        """
        Delete the approval file after a delay (best-effort, fire-and-forget).

        Runs in a daemon thread so it does not block the caller.
        """

        def _delete():
            try:
                if delay_seconds > 0:
                    time.sleep(delay_seconds)
                file_path = self._path(request_id)
                if file_path is not None and file_path.exists():
                    file_path.unlink()
                    logger.info(f"Deleted approval file: {request_id}")
            except Exception as e:
                logger.warning(f"Failed to delete approval file {request_id}: {e}")

        thread = threading.Thread(target=_delete, daemon=True)
        thread.start()

    @staticmethod
    def summarize_input(tool_name: str, input_data: dict) -> str:
        """
        Return a sanitized, 100-char summary of the tool input.

        Extracts the most relevant field based on tool type, sanitizes
        credentials, and truncates to 100 characters.
        """
        try:
            # Sanitize the input first
            sanitized = _sanitize_value(input_data)

            # Extract the most relevant field based on tool type
            if tool_name == "Bash":
                summary = sanitized.get("command", "")
            elif tool_name in ("Write", "Edit"):
                summary = sanitized.get("file_path", "")
            else:
                # For unknown tools, create a generic key=value summary
                parts = []
                for key, value in sanitized.items():
                    parts.append(f"{key}={value}")
                summary = ", ".join(parts)

            if not summary:
                summary = f"{tool_name}: (no input)"

            # Truncate to 100 chars
            if len(summary) > 100:
                summary = summary[:97] + "..."

            return summary

        except Exception as e:
            logger.warning(f"Failed to summarize input: {e}")
            return f"{tool_name}: (summary unavailable)"

    def _ensure_dir(self) -> None:
        """Create the queue directory with 0o700 permissions if it doesn't exist."""
        if not self.queue_dir.exists():
            self.queue_dir.mkdir(parents=True, mode=0o700)
        # Ensure permissions even if directory already existed
        os.chmod(str(self.queue_dir), 0o700)
