"""EPSS (Exploit Prediction Scoring System) API client.

Free API at api.first.org — no API key required.
Score range 0-1: probability a CVE will be exploited within 30 days.
Score > 0.7 → treat as high exploitation likelihood regardless of CVSS.
"""
from __future__ import annotations

try:
    import requests  # type: ignore[import]
except ImportError:
    requests = None  # type: ignore[assignment]

_EPSS_URL = "https://api.first.org/data/v1/epss"


def get_epss_score(cve_id: str) -> float | None:
    """Return EPSS probability score (0-1) for a CVE, or None on failure."""
    try:
        resp = requests.get(_EPSS_URL, params={"cve": cve_id}, timeout=8)
        resp.raise_for_status()
        data = resp.json().get("data", [])
        if data:
            return float(data[0]["epss"])
        return None
    except Exception:
        return None
