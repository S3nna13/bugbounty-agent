"""TTL-aware cache for intel feed data (KEV, EPSS)."""
from __future__ import annotations

import json
import logging
import time
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

_MEMORY_CACHE: dict[str, tuple[float, Any]] = {}  # key -> (expires_at, value)


def get_cached(key: str, ttl_seconds: float, disk_path: Path | None = None) -> Any | None:
    """Return cached value if not expired, else None."""
    now = time.monotonic()
    if key in _MEMORY_CACHE:
        expires_at, value = _MEMORY_CACHE[key]
        if now < expires_at:
            return value
        del _MEMORY_CACHE[key]

    if disk_path and disk_path.exists():
        try:
            meta_path = disk_path.with_suffix(".cache_meta.json")
            if meta_path.exists():
                meta = json.loads(meta_path.read_text())
                if time.time() < meta.get("expires_at", 0):
                    value = json.loads(disk_path.read_text())
                    _MEMORY_CACHE[key] = (now + ttl_seconds, value)
                    return value
        except Exception as exc:
            logger.debug("cache_read_failed key=%s: %s", key, exc)
    return None


def set_cached(key: str, value: Any, ttl_seconds: float, disk_path: Path | None = None) -> None:
    """Store value in memory (and optionally disk) cache."""
    now = time.monotonic()
    _MEMORY_CACHE[key] = (now + ttl_seconds, value)

    if disk_path:
        try:
            disk_path.parent.mkdir(parents=True, exist_ok=True)
            disk_path.write_text(json.dumps(value))
            meta_path = disk_path.with_suffix(".cache_meta.json")
            meta_path.write_text(json.dumps({"expires_at": time.time() + ttl_seconds}))
        except Exception as exc:
            logger.debug("cache_write_failed key=%s: %s", key, exc)
