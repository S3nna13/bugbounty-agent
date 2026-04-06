"""Tests for platform bridge idempotency (pre-flight dedup) and rate limiting."""
from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock, patch

from BUGBOUNTY_AGENT.evidence.models import FindingRecord
from BUGBOUNTY_AGENT.platforms.bridge import PlatformBridge


def _make_finding(fid: str = "f1", title: str = "XSS in login",
                  desc: str = "Reflected XSS", url: str = "https://example.com/login",
                  severity: str = "high") -> FindingRecord:
    return FindingRecord(
        id=fid, engagement_id="eng-1", title=title,
        description=desc, cwe_ids=[], severity_guess=severity,
        status="new", evidence_ids=[], raw={"url": url},
    )


def test_duplicate_submission_skipped():
    """If finding already submitted in local store, skip API call entirely."""
    store = MagicMock()
    store.list_platform_reports.return_value = [
        {"finding_id": "f1", "status": "submitted", "platform_report_id": "RPT-123"}
    ]
    adapter = MagicMock()
    audit = MagicMock()
    bridge = PlatformBridge(
        adapter=adapter, store=store, audit=audit,
        engagement_id="eng-1", platform_name="hackerone",
    )
    result = bridge.submit_finding(
        _make_finding(), program_handle="test", dry_run=False,
    )
    # Should NOT hit the remote API at all
    adapter.submit_report.assert_not_called()
    adapter.list_reports.assert_not_called()
    assert result == "RPT-123"


def test_preflight_row_written_before_api_call():
    """A 'submitting' row must be written BEFORE the adapter submit_report call."""
    store = MagicMock()
    store.list_platform_reports.return_value = []  # no existing submission
    adapter = MagicMock()
    adapter.list_reports.return_value = []
    adapter.submit_report.return_value = "RPT-456"
    audit = MagicMock()

    bridge = PlatformBridge(
        adapter=adapter, store=store, audit=audit,
        engagement_id="eng-1", platform_name="hackerone",
    )
    result = bridge.submit_finding(
        _make_finding(), program_handle="test", dry_run=False,
    )

    # The first add_platform_report call should be status="submitting"
    first_call = store.add_platform_report.call_args_list[0]
    assert first_call.kwargs["status"] == "submitting"
    assert first_call.kwargs["platform_report_id"].startswith("pending:")

    # The adapter should have been called
    adapter.submit_report.assert_called_once()
    assert result == "RPT-456"


def test_status_updated_to_failed_on_error():
    """If submit_report raises, the pre-flight row status should be 'failed:...'."""
    store = MagicMock()
    store.list_platform_reports.return_value = []
    adapter = MagicMock()
    adapter.list_reports.return_value = []
    adapter.submit_report.side_effect = RuntimeError("connection refused")
    audit = MagicMock()

    bridge = PlatformBridge(
        adapter=adapter, store=store, audit=audit,
        engagement_id="eng-1", platform_name="hackerone",
    )
    try:
        bridge.submit_finding(_make_finding(), program_handle="test")
    except RuntimeError:
        pass

    store.update_platform_report_status.assert_called_once()
    args = store.update_platform_report_status.call_args
    assert args[0][0].startswith("pending:")
    assert args[0][1].startswith("failed:")


def test_rate_limit_enforces_interval():
    """rate_limit() should sleep when called faster than _MIN_REQUEST_INTERVAL."""
    import BUGBOUNTY_AGENT.platforms.rate_limit as rl

    # Reset module state
    rl._last_request_time = 0.0

    with patch.object(rl.time, "monotonic", side_effect=[100.0, 100.0, 100.5, 100.5]) as mock_mono, \
         patch.object(rl.time, "sleep") as mock_sleep:
        # First call: elapsed is huge (100.0 - 0.0), no sleep needed
        rl.rate_limit()
        mock_sleep.assert_not_called()

        # Second call: elapsed = 100.5 - 100.0 = 0.5 < 1.0, should sleep 0.5
        rl.rate_limit()
        mock_sleep.assert_called_once_with(0.5)
