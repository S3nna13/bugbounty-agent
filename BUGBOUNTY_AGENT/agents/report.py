from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from BUGBOUNTY_AGENT.agents.pool import AgentTask
from BUGBOUNTY_AGENT.evidence.store import EvidenceStore
from BUGBOUNTY_AGENT.policy.audit import AuditLog
from BUGBOUNTY_AGENT.policy.schema import ScopeManifest
from BUGBOUNTY_AGENT.reporting.report import render_report


@dataclass
class ReportAgent:
    manifest: ScopeManifest
    store: EvidenceStore
    audit: AuditLog
    engagement_id: str
    data_dir: Path

    def run(self, task: AgentTask) -> str:
        try:
            findings = self.store.list_findings(self.engagement_id)
            report_p = self.data_dir / "report.md"
            render_report(self.manifest.name, findings, report_p)
            self.audit.append("agent_report_written",
                              {"path": str(report_p), "findings": len(findings),
                               "engagement_id": self.engagement_id})
            return f"report_ok:findings={len(findings)}:path={report_p}"
        except Exception as e:
            self.audit.append("agent_report_error",
                              {"error": str(e), "engagement_id": self.engagement_id})
            return f"report_error:{e}"
