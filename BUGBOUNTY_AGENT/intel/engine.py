"""CVEIntelEngine: orchestrate NVD + EPSS + CISA KEV enrichment for findings."""
from __future__ import annotations

import re
from dataclasses import dataclass

from BUGBOUNTY_AGENT.evidence.models import FindingRecord
from BUGBOUNTY_AGENT.logging import get_logger
from BUGBOUNTY_AGENT.intel.kev import KEVCatalog, load_kev_catalog
from BUGBOUNTY_AGENT.intel.epss import get_epss_scores_batch

log = get_logger(__name__)
_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)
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

    def enrich_finding(
        self,
        finding: FindingRecord,
        kev_catalog: KEVCatalog | None = None,
        epss_scores: dict[str, float] | None = None,
    ) -> FindingRecord:
        """Extract CVE IDs from finding description, enrich with intel sources."""
        cve_ids = list({m.upper() for m in _CVE_RE.findall(finding.description)})
        if not cve_ids:
            return finding

        intel: dict = {"cves": cve_ids, "kev_exploited": False, "epss_max": None}

        if self.kev_enabled:
            try:
                kev = kev_catalog if kev_catalog is not None else load_kev_catalog()
                exploited = any(kev.is_exploited(c) for c in cve_ids)
                intel["kev_exploited"] = exploited
                if exploited:
                    finding = finding.model_copy(
                        update={"severity_guess": _max_severity(finding.severity_guess, "critical")}
                    )
            except Exception as exc:
                log.warning("intel_enrichment_failed finding=%s: %s", finding.id, exc)

        if self.epss_enabled:
            try:
                if epss_scores is not None:
                    scores = [epss_scores[c] for c in cve_ids if c in epss_scores]
                else:
                    batch = get_epss_scores_batch(cve_ids)
                    scores = list(batch.values())
                if scores:
                    max_epss = max(scores)
                    intel["epss_max"] = max_epss
                    if max_epss >= self.epss_threshold:
                        finding = finding.model_copy(
                            update={"severity_guess": _max_severity(finding.severity_guess, "high")}
                        )
            except Exception as exc:
                log.warning("intel_enrichment_failed finding=%s: %s", finding.id, exc)

        raw = {**finding.raw, "cve_intel": intel}
        return finding.model_copy(update={"raw": raw})

    def bulk_enrich(self, findings: list[FindingRecord]) -> list[FindingRecord]:
        # Load KEV catalog once for all findings
        kev_catalog: KEVCatalog | None = None
        if self.kev_enabled:
            try:
                kev_catalog = load_kev_catalog()
            except Exception as exc:
                log.warning("kev_catalog_load_failed: %s", exc)

        # Collect all CVE IDs across findings, fetch EPSS scores in one batch
        epss_scores: dict[str, float] = {}
        if self.epss_enabled:
            all_cve_ids: list[str] = []
            for f in findings:
                all_cve_ids.extend(
                    m.upper() for m in _CVE_RE.findall(f.description)
                )
            unique_cves = list(set(all_cve_ids))
            if unique_cves:
                try:
                    epss_scores = get_epss_scores_batch(unique_cves)
                except Exception as exc:
                    log.warning("epss_batch_fetch_failed: %s", exc)

        return [
            self.enrich_finding(f, kev_catalog=kev_catalog, epss_scores=epss_scores)
            for f in findings
        ]
