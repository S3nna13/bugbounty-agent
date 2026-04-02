"""CVEIntelEngine: orchestrate NVD + EPSS + CISA KEV enrichment for findings."""
from __future__ import annotations
import re
from dataclasses import dataclass
from BUGBOUNTY_AGENT.evidence.models import FindingRecord
from BUGBOUNTY_AGENT.logging import get_logger
from BUGBOUNTY_AGENT.intel.kev import load_kev_catalog
from BUGBOUNTY_AGENT.intel.epss import get_epss_score

log = get_logger(__name__)
_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)
_SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def _max_severity(a: str | None, b: str) -> str:
    ra = _SEVERITY_RANK.get((a or "info").lower(), 0)
    rb = _SEVERITY_RANK.get(b.lower(), 0)
    return b if rb > ra else (a or "info")


@dataclass
class CVEIntelEngine:
    kev_enabled: bool = True
    epss_enabled: bool = True
    nvd_enabled: bool = False
    epss_threshold: float = 0.7

    def enrich_finding(self, finding: FindingRecord) -> FindingRecord:
        """Extract CVE IDs from finding description, enrich with intel sources."""
        cve_ids = list({m.upper() for m in _CVE_RE.findall(finding.description)})
        if not cve_ids:
            return finding

        intel: dict = {"cves": cve_ids, "kev_exploited": False, "epss_max": None}

        if self.kev_enabled:
            try:
                kev = load_kev_catalog()
                exploited = any(kev.is_exploited(c) for c in cve_ids)
                intel["kev_exploited"] = exploited
                if exploited:
                    finding = finding.model_copy(
                        update={"severity_guess": _max_severity(finding.severity_guess, "critical")}
                    )
            except Exception as e:
                pass

        if self.epss_enabled:
            try:
                scores = [s for s in (get_epss_score(c) for c in cve_ids) if s is not None]
                if scores:
                    max_epss = max(scores)
                    intel["epss_max"] = max_epss
                    if max_epss >= self.epss_threshold:
                        finding = finding.model_copy(
                            update={"severity_guess": _max_severity(finding.severity_guess, "high")}
                        )
            except Exception as e:
                pass

        raw = {**finding.raw, "cve_intel": intel}
        return finding.model_copy(update={"raw": raw})

    def bulk_enrich(self, findings: list[FindingRecord]) -> list[FindingRecord]:
        return [self.enrich_finding(f) for f in findings]
