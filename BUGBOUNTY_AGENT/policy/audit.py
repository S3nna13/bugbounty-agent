"""Append-only JSONL audit log with hash chain integrity."""

from __future__ import annotations

import fcntl
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

_GENESIS_HASH = "0" * 64


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _last_line(path: Path) -> str | None:
    """Read the last non-empty line of a file, or None if file is empty/missing."""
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

        # Use file locking to prevent concurrent write corruption
        with self.path.open("a", encoding="utf-8") as f:
            fcntl.flock(f.fileno(), fcntl.LOCK_EX)
            try:
                # Compute prev_hash from the last record in the file
                last = _last_line(self.path)
                if last is not None:
                    prev_hash = hashlib.sha256(last.encode("utf-8")).hexdigest()
                else:
                    prev_hash = _GENESIS_HASH

                # Now add integrity fields to the record
                line_obj["record_hash"] = digest
                line_obj["prev_hash"] = prev_hash
                line = json.dumps(line_obj, sort_keys=True, default=str) + "\n"
                f.write(line)
            finally:
                fcntl.flock(f.fileno(), fcntl.LOCK_UN)
        return digest
