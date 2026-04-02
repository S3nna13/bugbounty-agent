"""Append-only JSONL audit log with hash chain integrity."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from filelock import FileLock

_GENESIS_HASH = "0" * 64


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _last_line_from_handle(path: Path) -> str | None:
    """Read the last non-empty line by reading the file at *path*.

    This is called while the caller already holds the FileLock, so no
    second-fd TOCTOU race is possible -- only one process can be inside
    the critical section at a time.
    """
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return None
    lines = [ln for ln in text.splitlines() if ln.strip()]
    return lines[-1] if lines else None


class AuditLog:
    """Immutable audit trail (append-only file) with hash chain."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = FileLock(str(self.path) + ".lock")

    def append(self, event_type: str, payload: dict[str, Any]) -> str:
        # Build the base record WITHOUT record_hash and prev_hash.
        # The record_hash is computed over this base record only (before adding
        # record_hash and prev_hash), ensuring deterministic verification.
        line_obj: dict[str, Any] = {
            "ts": _utc_now_iso(),
            "event_type": event_type,
            "payload": payload,
        }
        base_raw = json.dumps(line_obj, sort_keys=True, default=str)
        # Full 64-character SHA-256 hex digest (no truncation)
        digest = hashlib.sha256(base_raw.encode("utf-8")).hexdigest()

        # Use cross-platform FileLock to prevent concurrent write corruption.
        # Both the read of prev_hash and the write happen inside the same lock
        # -- fixing the TOCTOU race that existed when _last_line() opened a
        # separate file descriptor outside the lock.
        with self._lock:
            last = _last_line_from_handle(self.path)
            if last is not None:
                prev_hash = hashlib.sha256(last.encode("utf-8")).hexdigest()
            else:
                prev_hash = _GENESIS_HASH

            # Now add integrity fields to the record
            line_obj["record_hash"] = digest
            line_obj["prev_hash"] = prev_hash
            line = json.dumps(line_obj, sort_keys=True, default=str) + "\n"
            with self.path.open("a", encoding="utf-8") as f:
                f.write(line)
        return digest


def verify_chain(path: str | Path) -> tuple[bool, list[str]]:
    """Verify the integrity of an audit log file.

    Reads all records, recomputes each ``record_hash``, and validates
    ``prev_hash`` linkage.

    Returns:
        ``(valid, errors)`` where *valid* is ``True`` when the chain is
        intact and *errors* is a list of human-readable problem descriptions.
    """
    path = Path(path)
    errors: list[str] = []

    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return True, []

    lines = [ln for ln in text.splitlines() if ln.strip()]
    if not lines:
        return True, []

    prev_line: str | None = None
    for idx, raw_line in enumerate(lines):
        try:
            record = json.loads(raw_line)
        except json.JSONDecodeError as exc:
            errors.append(f"Line {idx}: invalid JSON -- {exc}")
            continue

        # --- Check record_hash ---
        stored_hash = record.get("record_hash", "")
        # Rebuild base record (without record_hash and prev_hash)
        base = {k: v for k, v in record.items() if k not in ("record_hash", "prev_hash")}
        base_raw = json.dumps(base, sort_keys=True, default=str)
        expected_hash = hashlib.sha256(base_raw.encode("utf-8")).hexdigest()
        if stored_hash != expected_hash:
            errors.append(
                f"Line {idx}: record_hash mismatch "
                f"(stored={stored_hash[:16]}... expected={expected_hash[:16]}...)"
            )

        # --- Check prev_hash linkage ---
        stored_prev = record.get("prev_hash", "")
        if prev_line is None:
            expected_prev = _GENESIS_HASH
        else:
            expected_prev = hashlib.sha256(prev_line.encode("utf-8")).hexdigest()

        if stored_prev != expected_prev:
            errors.append(
                f"Line {idx}: prev_hash mismatch "
                f"(stored={stored_prev[:16]}... expected={expected_prev[:16]}...)"
            )

        prev_line = raw_line

    return len(errors) == 0, errors
