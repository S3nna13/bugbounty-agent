from pathlib import Path
from unittest.mock import MagicMock, patch


def test_bridge_pending_key_uses_finding_id():
    """Pre-flight row should use finding_id, not literal 'pending'."""
    from BUGBOUNTY_AGENT.evidence.models import FindingRecord
    from BUGBOUNTY_AGENT.platforms.bridge import PlatformBridge

    store = MagicMock()
    store.list_platform_reports.return_value = []
    adapter = MagicMock()
    adapter.submit_report.return_value = "RPT-123"
    adapter.list_reports.return_value = []
    audit = MagicMock()

    bridge = PlatformBridge(
        adapter=adapter, store=store, audit=audit,
        engagement_id="eng-1", platform_name="test",
    )

    finding = FindingRecord(
        id="f-abc", engagement_id="eng-1",
        title="Test Finding", description="desc",
    )
    bridge.submit_finding(finding, program_handle="prog")

    # Pre-flight row should contain finding_id, not literal "pending"
    preflight_call = store.add_platform_report.call_args_list[0]
    platform_report_id = preflight_call[1].get("platform_report_id", "")
    assert "f-abc" in platform_report_id, (
        f"Expected finding_id in platform_report_id, got: {platform_report_id}"
    )
    assert platform_report_id != "pending", "Should not use literal 'pending'"


def test_ssrfmap_creates_request_file(tmp_path):
    """SSRFmap adapter should write a request file using target_url."""
    from BUGBOUNTY_AGENT.tools.adapters.ssrf import run_ssrfmap

    m = MagicMock(exit_code=0, argv=["ssrfmap"])
    with patch("BUGBOUNTY_AGENT.tools.adapters.ssrf.which_or_raise", return_value="ssrfmap"), \
         patch("BUGBOUNTY_AGENT.tools.adapters.ssrf.run_tool", return_value=m):
        run_ssrfmap("https://example.com/api?url=test", tmp_path)

    request_file = tmp_path / "request.txt"
    assert request_file.exists(), "request.txt should be created before invoking ssrfmap"
    content = request_file.read_text()
    assert "Host: example.com" in content
    assert "GET /api?url=test" in content
