"""TTL-aware cache for intel feed data (KEV, EPSS).

C7 fix: Disk cache wraps data in {"key": key, "value": value, "expires_at": float}
        and validates key on read -- returns None on mismatch.
C8 fix: Single atomic write via temp file + os.replace(). Uses time.time()
        consistently. No separate meta file.
"""
from __future__ import annotations

import json
import logging
import os
import tempfile
import time
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

_MEMORY_CACHE: dict[str, tuple[float, Any]] = {}  # key -> (expires_at, value)


def get_cached(key: str, ttl_seconds: float, disk_path: Path | None = None) -> Any | None:
    """Return cached value if not expired, else None."""
    now = time.time()
    if key in _MEMORY_CACHE:
        expires_at, value = _MEMORY_CACHE[key]
        if now < expires_at:
            return value
        del _MEMORY_CACHE[key]

    if disk_path and disk_path.exists():
        try:
            envelope = json.loads(disk_path.read_text())
            # C7: Validate key matches
            if envelope.get("key") != key:
                return None
            if now < envelope.get("expires_at", 0):
                value = envelope["value"]
                _MEMORY_CACHE[key] = (now + ttl_seconds, value)
                return value
        except Exception as exc:
            logger.debug("cache_read_failed key=%s: %s", key, exc)
    return None


def set_cached(key: str, value: Any, ttl_seconds: float, disk_path: Path | None = None) -> None:
    """Store value in memory (and optionally disk) cache."""
    now = time.time()
    _MEMORY_CACHE[key] = (now + ttl_seconds, value)

    if disk_path:
        try:
            disk_path.parent.mkdir(parents=True, exist_ok=True)
            envelope = {
                "key": key,
                "value": value,
                "expires_at": now + ttl_seconds,
            }
            # C8: Atomic write via temp file + os.replace()
            fd, tmp_path = tempfile.mkstemp(
                dir=str(disk_path.parent), suffix=".tmp"
            )
            try:
                with os.fdopen(fd, "w") as f:
                    json.dump(envelope, f)
                os.replace(tmp_path, str(disk_path))
            except BaseException:
                # Clean up temp file on failure
                import contextlib
                with contextlib.suppress(OSError):
                    os.unlink(tmp_path)
                raise
        except Exception as exc:
            logger.debug("cache_write_failed key=%s: %s", key, exc)
