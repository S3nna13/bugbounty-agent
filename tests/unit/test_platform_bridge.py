from pathlib import Path
from unittest.mock import MagicMock
from BUGBOUNTY_AGENT.platforms.bridge import PlatformBridge
from BUGBOUNTY_AGENT.platforms.adapter import PlatformReport, ReportStatus
from BUGBOUNTY_AGENT.evidence.store import EvidenceStore
from BUGBOUNTY_AGENT.evidence.models import FindingRecord
from BUGBOUNTY_AGENT.policy.audit import AuditLog

def _make_finding(title="XSS in login", desc="Reflected XSS", url="https://example.com/login",
                  severity="high"):
    return FindingRecord(
        id="f1", engagement_id="eng1", title=title,
        description=desc, cwe_ids=[], severity_guess=severity,
        status="new", evidence_ids=[], raw={"url": url}
    )

def test_dedup_blocks_exact_match(tmp_path: Path):
    store = EvidenceStore(tmp_path)
    audit = AuditLog(tmp_path / "audit.jsonl")
    adapter = MagicMock()
    # Existing report matches finding: same title, url, severity
    adapter.list_reports.return_value = [
        PlatformReport("1", "XSS in login", "high", ReportStatus.ACCEPTED,
                       "https://example.com/login", "acme", "hackerone")
    ]
    bridge = PlatformBridge(adapter=adapter, store=store, audit=audit, engagement_id="eng1")
    result = bridge.submit_finding(_make_finding(), program_handle="acme", dry_run=False)
    assert result is None
    adapter.submit_report.assert_not_called()

def test_submit_novel_finding(tmp_path: Path):
    store = EvidenceStore(tmp_path)
    audit = AuditLog(tmp_path / "audit.jsonl")
    adapter = MagicMock()
    adapter.list_reports.return_value = []
    adapter.submit_report.return_value = "report-999"
    bridge = PlatformBridge(adapter=adapter, store=store, audit=audit, engagement_id="eng1")
    result = bridge.submit_finding(_make_finding(), program_handle="acme", dry_run=False)
    assert result == "report-999"

def test_dry_run_does_not_submit(tmp_path: Path):
    store = EvidenceStore(tmp_path)
    audit = AuditLog(tmp_path / "audit.jsonl")
    adapter = MagicMock()
    adapter.list_reports.return_value = []
    bridge = PlatformBridge(adapter=adapter, store=store, audit=audit, engagement_id="eng1")
    result = bridge.submit_finding(_make_finding(), program_handle="acme", dry_run=True)
    assert result is None
    adapter.submit_report.assert_not_called()
