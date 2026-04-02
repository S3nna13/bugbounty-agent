"""Coverage tests for platform adapters: bugcrowd, intigriti, yeswehack."""
from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest

from BUGBOUNTY_AGENT.platforms.adapter import PlatformReport, ReportStatus
from BUGBOUNTY_AGENT.platforms.bugcrowd import BugcrowdAdapter
from BUGBOUNTY_AGENT.platforms.intigriti import IntigritiAdapter
from BUGBOUNTY_AGENT.platforms.yeswehack import YesWeHackAdapter


# ==================================================================
# BugcrowdAdapter
# ==================================================================

class TestBugcrowdAdapter:
    def test_no_key_returns_empty(self):
        a = BugcrowdAdapter(api_key="")
        assert a.list_reports("prog") == []
        assert a.sync_scope("prog") == {}
        assert a.get_report_status("r1") == ReportStatus.PENDING
        a.add_comment("r1", "test")  # should not raise

    def test_submit_report_no_key(self):
        a = BugcrowdAdapter(api_key="")
        with pytest.raises(ValueError, match="BUGCROWD_API_KEY"):
            a.submit_report("title", "desc", "high", "prog", "http://x")

    def test_headers(self):
        a = BugcrowdAdapter(api_key="secret-key")
        h = a._headers()
        assert h["Authorization"] == "Token secret-key"
        assert "application/json" in h["Accept"]

    def test_list_reports_success(self):
        a = BugcrowdAdapter(api_key="key")
        mock_resp = MagicMock()
        mock_resp.json.return_value = {"data": [
            {"id": "sub-1", "attributes": {"title": "XSS", "severity": "high", "state": "triaged"}},
            {"id": "sub-2", "attributes": {"title": "SQLi", "severity": "critical", "state": "resolved"}},
        ]}
        mock_resp.raise_for_status = MagicMock()
        with patch("httpx.get", return_value=mock_resp):
            reports = a.list_reports("my-prog")
        assert len(reports) == 2
        assert reports[0].report_id == "sub-1"
        assert reports[0].status == ReportStatus.TRIAGED
        assert reports[1].status == ReportStatus.RESOLVED

    def test_list_reports_exception(self):
        a = BugcrowdAdapter(api_key="key")
        with patch("httpx.get", side_effect=Exception("timeout")):
            assert a.list_reports("prog") == []

    def test_submit_report_success(self):
        a = BugcrowdAdapter(api_key="key")
        mock_resp = MagicMock()
        mock_resp.json.return_value = {"data": {"id": "new-sub-1"}}
        mock_resp.raise_for_status = MagicMock()
        with patch("httpx.post", return_value=mock_resp):
            rid = a.submit_report("XSS", "desc", "high", "prog", "http://x")
        assert rid == "new-sub-1"

    def test_submit_report_failure(self):
        a = BugcrowdAdapter(api_key="key")
        with patch("httpx.post", side_effect=Exception("500")):
            with pytest.raises(RuntimeError, match="Bugcrowd submit failed"):
                a.submit_report("XSS", "desc", "high", "prog", "http://x")

    def test_get_report_status_success(self):
        a = BugcrowdAdapter(api_key="key")
        mock_resp = MagicMock()
        mock_resp.json.return_value = {"data": {"attributes": {"state": "duplicate"}}}
        mock_resp.raise_for_status = MagicMock()
        with patch("httpx.get", return_value=mock_resp):
            assert a.get_report_status("r1") == ReportStatus.DUPLICATE

    def test_get_report_status_exception(self):
        a = BugcrowdAdapter(api_key="key")
        with patch("httpx.get", side_effect=Exception("err")):
            assert a.get_report_status("r1") == ReportStatus.PENDING

    def test_sync_scope_success(self):
        a = BugcrowdAdapter(api_key="key")
        mock_resp = MagicMock()
        mock_resp.json.return_value = {"data": {"targets": ["example.com"]}}
        mock_resp.raise_for_status = MagicMock()
        with patch("httpx.get", return_value=mock_resp):
            result = a.sync_scope("prog")
        assert "targets" in result

    def test_sync_scope_exception(self):
        a = BugcrowdAdapter(api_key="key")
        with patch("httpx.get", side_effect=Exception("err")):
            assert a.sync_scope("prog") == {}

    def test_add_comment_success(self):
        a = BugcrowdAdapter(api_key="key")
        with patch("httpx.post") as mock_post:
            a.add_comment("r1", "nice finding")
        mock_post.assert_called_once()

    def test_add_comment_exception(self):
        a = BugcrowdAdapter(api_key="key")
        with patch("httpx.post", side_effect=Exception("err")):
            a.add_comment("r1", "test")  # should not raise


# ==================================================================
# IntigritiAdapter
# ==================================================================

class TestIntigritiAdapter:
    def _make_adapter(self, client_secret: str = "sec", client_id: str = "cid") -> IntigritiAdapter:
        """Create adapter with OAuth token exchange pre-mocked."""
        return IntigritiAdapter(client_id=client_id, client_secret=client_secret)

    def test_no_secret_returns_empty(self):
        a = IntigritiAdapter(client_id="", client_secret="")
        assert a.list_reports("prog") == []
        assert a.sync_scope("prog") == {}
        assert a.get_report_status("r1") == ReportStatus.PENDING
        a.add_comment("r1", "test")

    def test_submit_report_no_secret(self):
        a = IntigritiAdapter(client_id="", client_secret="")
        with pytest.raises(ValueError, match="INTIGRITI_CLIENT_SECRET"):
            a.submit_report("title", "desc", "high", "prog", "http://x")

    def test_headers(self):
        a = self._make_adapter(client_secret="my-secret")
        with patch.object(a, "_get_access_token", return_value="exchanged-token"):
            h = a._headers()
        assert h["Authorization"] == "Bearer exchanged-token"

    def test_list_reports_success(self):
        a = self._make_adapter()
        mock_resp = MagicMock()
        mock_resp.json.return_value = {"records": [
            {"id": "inti-1", "title": "IDOR", "state": {"status": "accepted"},
             "severity": {"value": "high"}},
        ]}
        mock_resp.raise_for_status = MagicMock()
        with patch.object(a, "_get_access_token", return_value="tok"), \
             patch("BUGBOUNTY_AGENT.platforms.intigriti.httpx") as mock_httpx:
            mock_httpx.get.return_value = mock_resp
            reports = a.list_reports("prog")
        assert len(reports) == 1
        assert reports[0].status == ReportStatus.ACCEPTED

    def test_list_reports_exception(self):
        a = self._make_adapter()
        with patch.object(a, "_get_access_token", return_value="tok"), \
             patch("BUGBOUNTY_AGENT.platforms.intigriti.httpx") as mock_httpx:
            mock_httpx.get.side_effect = Exception("err")
            assert a.list_reports("prog") == []

    def test_submit_report_success(self):
        a = self._make_adapter()
        mock_resp = MagicMock()
        mock_resp.json.return_value = {"id": "new-inti-1"}
        mock_resp.raise_for_status = MagicMock()
        with patch.object(a, "_get_access_token", return_value="tok"), \
             patch("BUGBOUNTY_AGENT.platforms.intigriti.httpx") as mock_httpx:
            mock_httpx.post.return_value = mock_resp
            rid = a.submit_report("IDOR", "desc", "high", "prog", "http://x")
        assert rid == "new-inti-1"

    def test_submit_report_failure(self):
        a = self._make_adapter()
        with patch.object(a, "_get_access_token", return_value="tok"), \
             patch("BUGBOUNTY_AGENT.platforms.intigriti.httpx") as mock_httpx:
            mock_httpx.post.side_effect = Exception("500")
            with pytest.raises(RuntimeError, match="Intigriti submit failed"):
                a.submit_report("IDOR", "desc", "high", "prog", "http://x")

    def test_get_report_status_success(self):
        a = self._make_adapter()
        mock_resp = MagicMock()
        mock_resp.json.return_value = {"state": {"status": "resolved"}}
        mock_resp.raise_for_status = MagicMock()
        with patch.object(a, "_get_access_token", return_value="tok"), \
             patch("BUGBOUNTY_AGENT.platforms.intigriti.httpx") as mock_httpx:
            mock_httpx.get.return_value = mock_resp
            assert a.get_report_status("r1") == ReportStatus.RESOLVED

    def test_get_report_status_exception(self):
        a = self._make_adapter()
        with patch.object(a, "_get_access_token", return_value="tok"), \
             patch("BUGBOUNTY_AGENT.platforms.intigriti.httpx") as mock_httpx:
            mock_httpx.get.side_effect = Exception("err")
            assert a.get_report_status("r1") == ReportStatus.PENDING

    def test_sync_scope_success(self):
        a = self._make_adapter()
        mock_resp = MagicMock()
        mock_resp.json.return_value = {"domains": ["example.com"]}
        mock_resp.raise_for_status = MagicMock()
        with patch.object(a, "_get_access_token", return_value="tok"), \
             patch("BUGBOUNTY_AGENT.platforms.intigriti.httpx") as mock_httpx:
            mock_httpx.get.return_value = mock_resp
            result = a.sync_scope("prog")
        assert "domains" in result

    def test_sync_scope_exception(self):
        a = self._make_adapter()
        with patch.object(a, "_get_access_token", return_value="tok"), \
             patch("BUGBOUNTY_AGENT.platforms.intigriti.httpx") as mock_httpx:
            mock_httpx.get.side_effect = Exception("err")
            assert a.sync_scope("prog") == {}

    def test_add_comment_success(self):
        a = self._make_adapter()
        with patch.object(a, "_get_access_token", return_value="tok"), \
             patch("BUGBOUNTY_AGENT.platforms.intigriti.httpx") as mock_httpx:
            a.add_comment("r1", "comment")
        mock_httpx.post.assert_called_once()

    def test_add_comment_exception(self):
        a = self._make_adapter()
        with patch.object(a, "_get_access_token", return_value="tok"), \
             patch("BUGBOUNTY_AGENT.platforms.intigriti.httpx") as mock_httpx:
            mock_httpx.post.side_effect = Exception("err")
            a.add_comment("r1", "test")


# ==================================================================
# YesWeHackAdapter
# ==================================================================

class TestYesWeHackAdapter:
    def test_no_token_returns_empty(self):
        a = YesWeHackAdapter(token="")
        assert a.list_reports("prog") == []
        assert a.sync_scope("prog") == {}
        assert a.get_report_status("r1") == ReportStatus.PENDING
        a.add_comment("r1", "test")

    def test_submit_report_no_token(self):
        a = YesWeHackAdapter(token="")
        with pytest.raises(ValueError, match="YESWEHACK_TOKEN"):
            a.submit_report("title", "desc", "high", "prog", "http://x")

    def test_headers(self):
        a = YesWeHackAdapter(token="my-token")
        h = a._headers()
        assert h["Authorization"] == "Bearer my-token"

    def test_list_reports_success(self):
        a = YesWeHackAdapter(token="tok")
        mock_resp = MagicMock()
        mock_resp.json.return_value = {"items": [
            {"id": 42, "title": "RCE", "status": {"workflow_state": "fixed"},
             "cvss": {"criticity": "critical"}},
        ]}
        mock_resp.raise_for_status = MagicMock()
        with patch("httpx.get", return_value=mock_resp):
            reports = a.list_reports("prog")
        assert len(reports) == 1
        assert reports[0].status == ReportStatus.RESOLVED
        assert reports[0].report_id == "42"

    def test_list_reports_exception(self):
        a = YesWeHackAdapter(token="tok")
        with patch("httpx.get", side_effect=Exception("err")):
            assert a.list_reports("prog") == []

    def test_submit_report_success(self):
        a = YesWeHackAdapter(token="tok")
        mock_resp = MagicMock()
        mock_resp.json.return_value = {"id": 99}
        mock_resp.raise_for_status = MagicMock()
        with patch("httpx.post", return_value=mock_resp):
            rid = a.submit_report("RCE", "desc", "critical", "prog", "http://x")
        assert rid == "99"

    def test_submit_report_failure(self):
        a = YesWeHackAdapter(token="tok")
        with patch("httpx.post", side_effect=Exception("500")):
            with pytest.raises(RuntimeError, match="YesWeHack submit failed"):
                a.submit_report("RCE", "desc", "critical", "prog", "http://x")

    def test_get_report_status_success(self):
        a = YesWeHackAdapter(token="tok")
        mock_resp = MagicMock()
        mock_resp.json.return_value = {"status": {"workflow_state": "duplicate"}}
        mock_resp.raise_for_status = MagicMock()
        with patch("httpx.get", return_value=mock_resp):
            assert a.get_report_status("r1") == ReportStatus.DUPLICATE

    def test_get_report_status_exception(self):
        a = YesWeHackAdapter(token="tok")
        with patch("httpx.get", side_effect=Exception("err")):
            assert a.get_report_status("r1") == ReportStatus.PENDING

    def test_sync_scope_success(self):
        a = YesWeHackAdapter(token="tok")
        mock_resp = MagicMock()
        mock_resp.json.return_value = {"scope": ["example.com"]}
        mock_resp.raise_for_status = MagicMock()
        with patch("httpx.get", return_value=mock_resp):
            result = a.sync_scope("prog")
        assert "scope" in result

    def test_sync_scope_exception(self):
        a = YesWeHackAdapter(token="tok")
        with patch("httpx.get", side_effect=Exception("err")):
            assert a.sync_scope("prog") == {}

    def test_add_comment_success(self):
        a = YesWeHackAdapter(token="tok")
        with patch("httpx.post") as mock_post:
            a.add_comment("r1", "comment")
        mock_post.assert_called_once()

    def test_add_comment_exception(self):
        a = YesWeHackAdapter(token="tok")
        with patch("httpx.post", side_effect=Exception("err")):
            a.add_comment("r1", "test")
