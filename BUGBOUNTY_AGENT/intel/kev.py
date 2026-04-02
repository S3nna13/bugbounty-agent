"""CISA Known Exploited Vulnerabilities (KEV) catalog loader.

Free JSON endpoint, no API key required. Updated daily by CISA.
Indicates CVEs actively exploited in the wild -- highest priority for remediation.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass, field
from pathlib import Path

from .cache import get_cached, set_cached

try:
    import requests  # type: ignore[import]
except ImportError:
    requests = None  # type: ignore[assignment]

logger = logging.getLogger(__name__)

_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
_KEV_TTL = 3600.0  # 1 hour
_KEV_CACHE_PATH = Path.home() / ".cache" / "bb_agent" / "kev_catalog.json"


@dataclass
class KEVCatalog:
    _cves: set[str] = field(default_factory=set)

    def is_exploited(self, cve_id: str) -> bool:
        return cve_id.upper() in self._cves

    @property
    def count(self) -> int:
        return len(self._cves)


def load_kev_catalog(url: str = _KEV_URL) -> KEVCatalog:
    """Download and parse the CISA KEV catalog. Returns empty catalog on failure."""
    cached = get_cached("kev_catalog", _KEV_TTL, _KEV_CACHE_PATH)
    if cached is not None:
        return KEVCatalog(_cves=set(cached))

    if requests is None:
        raise RuntimeError(
            "The 'requests' package is required for KEV catalog loading. "
            "Install it with: pip install requests"
        )

    try:
        resp = requests.get(url, timeout=10)
        resp.raise_for_status()
        data = resp.json()
        cves = {v["cveID"].upper() for v in data.get("vulnerabilities", [])}
        set_cached("kev_catalog", list(cves), _KEV_TTL, _KEV_CACHE_PATH)
        return KEVCatalog(_cves=cves)
    except Exception as exc:
        logger.warning("kev_catalog_fetch_failed: %s", exc)
        return KEVCatalog()
