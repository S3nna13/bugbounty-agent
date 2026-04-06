from unittest.mock import patch, MagicMock
from BUGBOUNTY_AGENT.platforms.hackerone import HackerOneAdapter
from BUGBOUNTY_AGENT.platforms.adapter import ReportStatus

def test_returns_empty_without_token():
    adapter = HackerOneAdapter(api_token="")
    assert adapter.list_reports("acme") == []

def test_list_reports_parses_response():
    adapter = HackerOneAdapter(api_token="tok")
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = {"data": [
        {"id": "1", "attributes": {"title": "XSS", "severity": {"rating": "high"},
         "state": "triaged"}, "relationships": {}}
    ]}
    with patch("httpx.get", return_value=mock_resp):
        reports = adapter.list_reports("acme")
    assert len(reports) == 1
    assert reports[0].report_id == "1"
    assert reports[0].status == ReportStatus.TRIAGED

def test_submit_report_returns_id():
    adapter = HackerOneAdapter(api_token="tok")
    # Mock the program lookup response
    mock_program_resp = MagicMock()
    mock_program_resp.status_code = 200
    mock_program_resp.json.return_value = {"data": [{"id": "777"}]}
    # Mock the report submission response
    mock_submit_resp = MagicMock()
    mock_submit_resp.status_code = 201
    mock_submit_resp.json.return_value = {"data": {"id": "42"}}
    with patch("httpx.get", return_value=mock_program_resp):
        with patch("httpx.post", return_value=mock_submit_resp):
            rid = adapter.submit_report("XSS", "desc", "high", "acme", "https://x.com")
    assert rid == "42"
