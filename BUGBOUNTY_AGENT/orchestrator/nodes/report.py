"""Report node: ML enrichment, deduplication, threat intel, CVE intel, and report rendering."""

from __future__ import annotations

import logging
from collections.abc import Callable

from BUGBOUNTY_AGENT.orchestrator.nodes.state import (
    GraphState,
    RunContext,
    _audit,
    _findings_lock,
)
from BUGBOUNTY_AGENT.reporting.report import render_report

logger = logging.getLogger(__name__)


def make_report_node(ctx: RunContext) -> Callable[[GraphState], GraphState]:
    def _node(state: GraphState) -> GraphState:
        with _findings_lock:
            findings = list(ctx.findings)

        # ML enrichment — extracts CWEs, scores vuln likelihood (no-ops if transformers missing)
        try:
            from BUGBOUNTY_AGENT.ml.triage import enrich_finding_with_ml
            findings = [enrich_finding_with_ml(f) for f in findings]
        except Exception as e:
            logger.warning("ML enrichment failed: %s", e, exc_info=True)

        # Deduplication — exact hash first, then semantic if sentence-transformers installed
        try:
            from BUGBOUNTY_AGENT.ml.dedup import deduplicate_findings
            findings = deduplicate_findings(findings)
        except Exception as e:
            logger.warning("Deduplication failed: %s", e, exc_info=True)

        # Optional threat intel enrichment (requires manifest flags + API keys)
        if ctx.manifest.threat_intel_enabled:
            try:
                from BUGBOUNTY_AGENT.tools.adapters.threat_intel import enrich_finding
                enriched = []
                for f in findings:
                    enriched.append(
                        enrich_finding(f, ctx.policy, ctx.audit, ctx.engagement_id)
                    )
                findings = enriched
            except Exception as e:
                logger.warning("Threat intel enrichment failed: %s", e, exc_info=True)

        # CVE intelligence enrichment (NVD + EPSS + CISA KEV)
        if ctx.manifest.nvd_enabled or ctx.manifest.epss_enabled or ctx.manifest.kev_enabled:
            try:
                from BUGBOUNTY_AGENT.intel.engine import CVEIntelEngine
                intel_engine = CVEIntelEngine(
                    kev_enabled=ctx.manifest.kev_enabled,
                    epss_enabled=ctx.manifest.epss_enabled,
                    nvd_enabled=ctx.manifest.nvd_enabled,
                )
                findings = intel_engine.bulk_enrich(findings)
            except Exception as e:
                logger.warning("CVE intel enrichment failed: %s", e, exc_info=True)

        for f in findings:
            ctx.store.add_finding(f)
        report_p = ctx.data_dir / "report.md"
        render_report(ctx.manifest.name, ctx.store.list_findings(ctx.engagement_id), report_p)
        _audit(ctx, "report_written", {"path": str(report_p)})
        steps = list(state.get("steps") or [])
        return {"steps": steps, "report_path": str(report_p)}

    return _node
