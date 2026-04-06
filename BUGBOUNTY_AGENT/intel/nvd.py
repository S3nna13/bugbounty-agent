"""NVD (National Vulnerability Database) API client.

REST API v2.0 at services.nvd.nist.gov -- no API key required (rate-limited).
Optional NVD_API_KEY header for higher rate limits.

Returns structured CVE data: CVSS v3.1 score, vector string, description, references.
"""
from __future__ import annotations

import logging
import os
import time
from pathlib import Path
from typing import Any

from .cache import get_cached, set_cached

try:
    import requests  # type: ignore[import]
except ImportError:
    requests = None  # type: ignore[assignment]

logger = logging.getLogger(__name__)

_NVD_BASE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
_NVD_TTL = 86400.0  # 24 hours
_NVD_CACHE_PATH = Path.home() / ".cache" / "bb_agent" / "nvd_cves.json"


def _build_headers() -> dict[str, str]:
    """Build request headers, optionally including the NVD API key."""
    headers: dict[str, str] = {"Accept": "application/json"}
    api_key = os.environ.get("NVD_API_KEY", "")
    if api_key:
        headers["apiKey"] = api_key
    return headers


def _extract_cve_data(cve_item: dict[str, Any]) -> dict[str, Any]:
    """Extract relevant fields from an NVD CVE item."""
    cve = cve_item.get("cve", {})
    result: dict[str, Any] = {
        "cvss_v31_score": None,
        "cvss_v31_vector": None,
        "description": None,
        "references": [],
    }

    # Extract description (prefer English)
    descriptions = cve.get("descriptions", [])
    for desc in descriptions:
        if desc.get("lang") == "en":
            result["description"] = desc.get("value")
            break
    if result["description"] is None and descriptions:
        result["description"] = descriptions[0].get("value")

    # Extract CVSS v3.1 data from metrics
    metrics = cve.get("metrics", {})
    cvss_v31_list = metrics.get("cvssMetricV31", [])
    if cvss_v31_list:
        cvss_data = cvss_v31_list[0].get("cvssData", {})
        result["cvss_v31_score"] = cvss_data.get("baseScore")
        result["cvss_v31_vector"] = cvss_data.get("vectorString")

    # Extract references
    references = cve.get("references", [])
    result["references"] = [ref.get("url") for ref in references if ref.get("url")]

    return result


class NVDClient:
    """Client for the NVD REST API v2.0."""

    def __init__(self, timeout: int = 15) -> None:
        self.timeout = timeout

    def fetch_cve(self, cve_id: str) -> dict[str, Any] | None:
        """Fetch CVE data from NVD for a single CVE ID.

        Returns dict with cvss_v31_score, cvss_v31_vector, description,
        references -- or None on failure.
        """
        if requests is None:
            raise RuntimeError(
                "The 'requests' package is required for NVD API access. "
                "Install it with: pip install requests"
            )

        cache_key = f"nvd:{cve_id.upper()}"
        cached = get_cached(cache_key, _NVD_TTL, _NVD_CACHE_PATH)
        if cached is not None:
            return cached

        url = f"{_NVD_BASE_URL}?cveId={cve_id}"
        try:
            resp = requests.get(url, headers=_build_headers(), timeout=self.timeout)
            resp.raise_for_status()
            data = resp.json()

            vulnerabilities = data.get("vulnerabilities", [])
            if not vulnerabilities:
                logger.warning("nvd_cve_not_found cve_id=%s", cve_id)
                return None

            result = _extract_cve_data(vulnerabilities[0])
            set_cached(cache_key, result, _NVD_TTL, _NVD_CACHE_PATH)
            return result
        except Exception as exc:
            logger.warning("nvd_fetch_failed cve_id=%s: %s", cve_id, exc)
            return None

    def fetch_cves_batch(self, cve_ids: list[str]) -> dict[str, dict[str, Any]]:
        """Fetch CVE data for multiple CVE IDs.

        NVD API v2.0 does not support batch queries, so this iterates
        over individual CVE IDs. Results are cached individually.

        Returns dict mapping CVE ID -> extracted data.
        """
        if not cve_ids:
            return {}

        results: dict[str, dict[str, Any]] = {}
        has_api_key = bool(os.environ.get("NVD_API_KEY", ""))
        for idx, cve_id in enumerate(cve_ids):
            # Check cache first to avoid unnecessary rate-limit sleep
            cache_key = f"nvd:{cve_id.upper()}"
            cached = get_cached(cache_key, _NVD_TTL, _NVD_CACHE_PATH)
            if cached is not None:
                results[cve_id.upper()] = cached
                continue
            # Cache miss — rate limit before API call
            if not has_api_key and idx > 0:
                time.sleep(6)
            data = self.fetch_cve(cve_id)
            if data is not None:
                results[cve_id.upper()] = data
        return results
