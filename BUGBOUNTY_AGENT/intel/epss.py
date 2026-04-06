"""EPSS (Exploit Prediction Scoring System) API client.

Free API at api.first.org -- no API key required.
Score range 0-1: probability a CVE will be exploited within 30 days.
Score > 0.7 -> treat as high exploitation likelihood regardless of CVSS.
"""
from __future__ import annotations

import logging
from pathlib import Path

from .cache import get_cached, set_cached

try:
    import requests  # type: ignore[import]
except ImportError:
    requests = None  # type: ignore[assignment]

logger = logging.getLogger(__name__)

_EPSS_URL = "https://api.first.org/data/v1/epss"
_EPSS_TTL = 3600.0  # 1 hour
_EPSS_CACHE_PATH = Path.home() / ".cache" / "bb_agent" / "epss_scores.json"


def get_epss_scores_batch(cve_ids: list[str]) -> dict[str, float]:
    """Fetch EPSS scores for multiple CVEs in one API call."""
    if not cve_ids:
        return {}

    if requests is None:
        raise RuntimeError(
            "The 'requests' package is required for EPSS score fetching. "
            "Install it with: pip install requests"
        )

    # Check cache first -- build a cache key from sorted CVE IDs
    cache_key = "epss_batch:" + ",".join(sorted(cve_ids))
    cached = get_cached(cache_key, _EPSS_TTL, _EPSS_CACHE_PATH)
    if cached is not None:
        return cached

    # H12: Chunk into batches of 100; log warning if input exceeds 100
    if len(cve_ids) > 100:
        logger.warning(
            "epss_batch_exceeds_100 count=%d — splitting into chunks", len(cve_ids)
        )

    result: dict[str, float] = {}
    any_failed = False
    for i in range(0, len(cve_ids), 100):
        chunk = cve_ids[i : i + 100]
        cve_param = ",".join(chunk)
        url = f"https://api.first.org/data/v1/epss?cve={cve_param}"

        try:
            resp = requests.get(url, timeout=10)
            resp.raise_for_status()
            data = resp.json()
            for item in data.get("data", []):
                result[item["cve"]] = float(item["epss"])
        except Exception as exc:
            any_failed = True
            logger.warning("epss_batch_fetch_failed: %s", exc)

    if result and not any_failed:
        set_cached(cache_key, result, _EPSS_TTL, _EPSS_CACHE_PATH)
    return result


def get_epss_score(cve_id: str) -> float | None:
    """Fetch EPSS score for a single CVE (uses batch internally)."""
    scores = get_epss_scores_batch([cve_id])
    return scores.get(cve_id)
