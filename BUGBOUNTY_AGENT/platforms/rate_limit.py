"""Simple per-thread rate limiter for platform API calls.

All platform adapters call ``rate_limit()`` before every HTTP request to
ensure a minimum interval between outgoing calls.  This avoids triggering
HTTP 429 responses from bug-bounty platform APIs.
"""
from __future__ import annotations

import threading
import time

_MIN_REQUEST_INTERVAL: float = 1.0  # seconds between API calls

_lock = threading.Lock()
_last_request_time: float = 0.0


def rate_limit() -> None:
    """Sleep if necessary to maintain the minimum request interval."""
    global _last_request_time
    with _lock:
        now = time.monotonic()
        elapsed = now - _last_request_time
        if elapsed < _MIN_REQUEST_INTERVAL:
            time.sleep(_MIN_REQUEST_INTERVAL - elapsed)
        _last_request_time = time.monotonic()
