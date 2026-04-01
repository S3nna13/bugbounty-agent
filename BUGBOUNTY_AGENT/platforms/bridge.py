from __future__ import annotations
from typing import Any
from BUGBOUNTY_AGENT.evidence.models import FindingRecord
from BUGBOUNTY_AGENT.evidence.store import EvidenceStore
from BUGBOUNTY_AGENT.platforms.adapter import PlatformAdapter, ReportStatus
from BUGBOUNTY_AGENT.policy.audit import AuditLog

_SEVERITY_MAP = {"critical": "critical", "high": "high", "medium": "medium",
                  "low": "low", "info": "informational"}

class PlatformBridge:
    def __init__(self, *, adapter: PlatformAdapter, store: EvidenceStore,
                 audit: AuditLog, engagement_id: str,
                 platform_name: str = "unknown") -> None:
        self._adapter = adapter
        self._store = store
        self._audit = audit
        self._engagement_id = engagement_id
        self._platform_name = platform_name

    def submit_finding(self, finding: FindingRecord, *,
                       program_handle: str, dry_run: bool = False) -> str | None:
        existing = self._adapter.list_reports(program_handle)
        if self._is_duplicate(finding, existing):
            self._audit.append("platform_submit_skipped_duplicate",
                               {"finding_id": finding.id, "engagement_id": self._engagement_id})
            return None
        if dry_run:
            self._audit.append("platform_submit_dry_run",
                               {"finding_id": finding.id, "engagement_id": self._engagement_id})
            return None
        url = (finding.raw or {}).get("url", "")
        report_id = self._adapter.submit_report(
            title=finding.title,
            description=finding.description,
            severity=_SEVERITY_MAP.get(finding.severity_guess or "low", "low"),
            program_handle=program_handle,
            url=url,
        )
        self._store.add_platform_report(
            engagement_id=self._engagement_id, finding_id=finding.id,
            platform=self._platform_name, program_handle=program_handle,
            platform_report_id=report_id, status="pending",
        )
        self._audit.append("platform_submitted",
                           {"finding_id": finding.id, "report_id": report_id,
                            "engagement_id": self._engagement_id})
        return report_id

    def _is_duplicate(self, finding: FindingRecord, existing: list) -> bool:
        for r in existing:
            if r.title.lower().strip() == finding.title.lower().strip():
                return True
        return False

    def sync_report_statuses(self, program_handle: str) -> list[dict]:
        reports = self._store.list_platform_reports(self._engagement_id)
        changed = []
        for r in reports:
            if r["program_handle"] != program_handle:
                continue
            new_status = self._adapter.get_report_status(r["platform_report_id"])
            if new_status.value != r["status"]:
                self._store.update_platform_report_status(r["platform_report_id"], new_status.value)
                changed.append({**r, "new_status": new_status.value})
                self._audit.append("platform_status_changed",
                                   {"report_id": r["platform_report_id"],
                                    "old": r["status"], "new": new_status.value,
                                    "engagement_id": self._engagement_id})
        return changed
