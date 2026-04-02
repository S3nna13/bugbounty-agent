"""CISA Known Exploited Vulnerabilities (KEV) catalog loader.

Free JSON endpoint, no API key required. Updated daily by CISA.
Indicates CVEs actively exploited in the wild — highest priority for remediation.
"""
from __future__ import annotations
from dataclasses import dataclass, field

try:
    import requests  # type: ignore[import]
except ImportError:
    requests = None  # type: ignore[assignment]

_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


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
    try:
        resp = requests.get(url, timeout=10)
        resp.raise_for_status()
        data = resp.json()
        cves = {v["cveID"].upper() for v in data.get("vulnerabilities", [])}
        return KEVCatalog(_cves=cves)
    except Exception:
        return KEVCatalog()
