from BUGBOUNTY_AGENT.platforms.adapter import PlatformReport, ReportStatus

def test_platform_report_fields():
    r = PlatformReport(
        report_id="123", title="XSS", severity="high",
        status=ReportStatus.PENDING, url="https://h1.com/reports/123",
        program_handle="acme", platform="hackerone",
    )
    assert r.report_id == "123"
    assert r.status == ReportStatus.PENDING

def test_report_status_values():
    assert ReportStatus.ACCEPTED.value == "accepted"
    assert ReportStatus.DUPLICATE.value == "duplicate"
    assert ReportStatus.NA.value == "na"
    assert ReportStatus.INFORMATIVE.value == "informative"
    assert ReportStatus.PENDING.value == "pending"
    assert ReportStatus.TRIAGED.value == "triaged"
    assert ReportStatus.RESOLVED.value == "resolved"
