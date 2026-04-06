"""WS11: Platform adapter and notification hardening tests."""

from __future__ import annotations

import asyncio
import ipaddress
import logging
from unittest.mock import MagicMock, patch

import pytest

from BUGBOUNTY_AGENT.platforms.adapter import ReportStatus


# ---------------------------------------------------------------------------
# C15: Webhook SSRF protection
# ---------------------------------------------------------------------------

class TestWebhookSSRF:
    """Webhook URL validation: HTTPS required, allowlisted domains, no private IPs."""

    def test_rejects_http_url(self) -> None:
        from BUGBOUNTY_AGENT.notifications.webhook import WebhookNotifier
        with pytest.raises(ValueError, match="(?i)https"):
            WebhookNotifier(slack_url="http://hooks.slack.com/services/T/B/x")

    def test_rejects_private_ip_url(self) -> None:
        from BUGBOUNTY_AGENT.notifications.webhook import WebhookNotifier
        with pytest.raises(ValueError, match="(?i)private|blocked"):
            WebhookNotifier(slack_url="https://192.168.1.1/webhook")

    def test_rejects_localhost(self) -> None:
        from BUGBOUNTY_AGENT.notifications.webhook import WebhookNotifier
        with pytest.raises(ValueError, match="(?i)private|blocked"):
            WebhookNotifier(slack_url="https://127.0.0.1/webhook")

    def test_rejects_non_allowlisted_domain(self) -> None:
        from BUGBOUNTY_AGENT.notifications.webhook import WebhookNotifier
        with pytest.raises(ValueError, match="(?i)allow"):
            WebhookNotifier(slack_url="https://evil.com/webhook")

    def test_accepts_valid_slack_url(self) -> None:
        from BUGBOUNTY_AGENT.notifications.webhook import WebhookNotifier
        notifier = WebhookNotifier(
            slack_url="https://hooks.slack.com/services/T00/B00/xxxx"
        )
        assert notifier.slack_url == "https://hooks.slack.com/services/T00/B00/xxxx"

    def test_accepts_valid_discord_url(self) -> None:
        from BUGBOUNTY_AGENT.notifications.webhook import WebhookNotifier
        notifier = WebhookNotifier(
            discord_url="https://discord.com/api/webhooks/123/abc"
        )
        assert notifier.discord_url == "https://discord.com/api/webhooks/123/abc"

    def test_accepts_discordapp_url(self) -> None:
        from BUGBOUNTY_AGENT.notifications.webhook import WebhookNotifier
        notifier = WebhookNotifier(
            discord_url="https://discordapp.com/api/webhooks/123/abc"
        )
        assert notifier.discord_url == "https://discordapp.com/api/webhooks/123/abc"

    def test_accepts_empty_urls(self) -> None:
        """Empty URLs (disabled notifications) should be fine."""
        from BUGBOUNTY_AGENT.notifications.webhook import WebhookNotifier
        notifier = WebhookNotifier(slack_url="", discord_url="")
        assert notifier.slack_url == ""
        assert notifier.discord_url == ""


# ---------------------------------------------------------------------------
# C14: Intigriti OAuth token exchange
# ---------------------------------------------------------------------------

class TestIntigritiOAuth:
    """Intigriti adapter must exchange client credentials for an access token."""

    def test_uses_token_exchange_not_raw_secret(self) -> None:
        """The Authorization header must NOT contain the raw client_secret."""
        from BUGBOUNTY_AGENT.platforms.intigriti import IntigritiAdapter

        adapter = IntigritiAdapter(
            client_id="test_id", client_secret="test_secret"
        )
        # The _headers method should call _get_access_token, not use _secret directly
        with patch.object(adapter, "_get_access_token", return_value="exchanged_token"):
            headers = adapter._headers()
        assert headers["Authorization"] == "Bearer exchanged_token"
        assert "test_secret" not in headers["Authorization"]

    def test_token_exchange_calls_token_endpoint(self) -> None:
        from BUGBOUNTY_AGENT.platforms.intigriti import IntigritiAdapter

        adapter = IntigritiAdapter(
            client_id="cid", client_secret="csecret"
        )
        mock_response = MagicMock()
        mock_response.json.return_value = {
            "access_token": "new_token",
            "expires_in": 3600,
            "token_type": "Bearer",
        }
        mock_response.raise_for_status = MagicMock()

        with patch("BUGBOUNTY_AGENT.platforms.intigriti.httpx") as mock_httpx:
            mock_httpx.post.return_value = mock_response
            token = adapter._get_access_token()

        assert token == "new_token"
        mock_httpx.post.assert_called_once()
        call_kwargs = mock_httpx.post.call_args
        # Should POST to token endpoint with client credentials
        assert "token" in call_kwargs[0][0] or "token" in str(call_kwargs)

    def test_token_caching(self) -> None:
        """Token should be cached and reused within expiry window."""
        from BUGBOUNTY_AGENT.platforms.intigriti import IntigritiAdapter

        adapter = IntigritiAdapter(
            client_id="cid", client_secret="csecret"
        )
        mock_response = MagicMock()
        mock_response.json.return_value = {
            "access_token": "cached_token",
            "expires_in": 3600,
            "token_type": "Bearer",
        }
        mock_response.raise_for_status = MagicMock()

        with patch("BUGBOUNTY_AGENT.platforms.intigriti.httpx") as mock_httpx:
            mock_httpx.post.return_value = mock_response
            token1 = adapter._get_access_token()
            token2 = adapter._get_access_token()

        # Should only call the token endpoint once (cached)
        assert mock_httpx.post.call_count == 1
        assert token1 == token2 == "cached_token"


# ---------------------------------------------------------------------------
# C16: Bridge has no class-level asyncio.Semaphore
# ---------------------------------------------------------------------------

class TestBridgeNoClassSemaphore:
    """PlatformBridge must not have a class-level asyncio.Semaphore."""

    def test_no_class_level_semaphore(self) -> None:
        from BUGBOUNTY_AGENT.platforms.bridge import PlatformBridge

        # Check that _sem is NOT a class variable
        assert not hasattr(PlatformBridge, "_sem"), \
            "PlatformBridge should not have a class-level _sem attribute"

    def test_no_async_submit_method(self) -> None:
        """Dead async methods should be removed."""
        from BUGBOUNTY_AGENT.platforms.bridge import PlatformBridge

        assert not hasattr(PlatformBridge, "async_submit_finding"), \
            "Dead async_submit_finding method should be removed"

    def test_no_async_sync_method(self) -> None:
        from BUGBOUNTY_AGENT.platforms.bridge import PlatformBridge

        assert not hasattr(PlatformBridge, "async_sync_report_statuses"), \
            "Dead async_sync_report_statuses method should be removed"


# ---------------------------------------------------------------------------
# H25: Platform adapters log warnings on API errors
# ---------------------------------------------------------------------------

class TestAdapterErrorLogging:
    """All platform adapters must log warnings (not silently swallow errors)."""

    def _make_httpx_error(self) -> Exception:
        """Create a realistic httpx-style exception."""
        return RuntimeError("Connection refused")

    def test_hackerone_list_reports_logs_warning(self, caplog: pytest.LogCaptureFixture) -> None:
        from BUGBOUNTY_AGENT.platforms.hackerone import HackerOneAdapter

        adapter = HackerOneAdapter(api_token="tok", username="u")
        with patch("BUGBOUNTY_AGENT.platforms.hackerone.httpx") as mock_httpx:
            mock_httpx.get.side_effect = self._make_httpx_error()
            with caplog.at_level(logging.WARNING):
                result = adapter.list_reports("prog")

        assert result == []
        assert any("list_reports" in r.getMessage() or "Connection refused" in r.getMessage()
                    for r in caplog.records), f"Expected warning log, got: {caplog.text}"

    def test_hackerone_get_report_status_logs_warning(self, caplog: pytest.LogCaptureFixture) -> None:
        from BUGBOUNTY_AGENT.platforms.hackerone import HackerOneAdapter

        adapter = HackerOneAdapter(api_token="tok", username="u")
        with patch("BUGBOUNTY_AGENT.platforms.hackerone.httpx") as mock_httpx:
            mock_httpx.get.side_effect = self._make_httpx_error()
            with caplog.at_level(logging.WARNING):
                result = adapter.get_report_status("123")

        assert result == ReportStatus.PENDING
        assert any("get_report_status" in r.getMessage() or "Connection refused" in r.getMessage()
                    for r in caplog.records), f"Expected warning log, got: {caplog.text}"

    def test_bugcrowd_list_reports_logs_warning(self, caplog: pytest.LogCaptureFixture) -> None:
        from BUGBOUNTY_AGENT.platforms.bugcrowd import BugcrowdAdapter

        adapter = BugcrowdAdapter(api_key="key")
        with patch("BUGBOUNTY_AGENT.platforms.bugcrowd.httpx") as mock_httpx:
            mock_httpx.get.side_effect = self._make_httpx_error()
            with caplog.at_level(logging.WARNING):
                result = adapter.list_reports("prog")

        assert result == []
        assert any("Connection refused" in r.getMessage() for r in caplog.records)

    def test_bugcrowd_get_report_status_logs_warning(self, caplog: pytest.LogCaptureFixture) -> None:
        from BUGBOUNTY_AGENT.platforms.bugcrowd import BugcrowdAdapter

        adapter = BugcrowdAdapter(api_key="key")
        with patch("BUGBOUNTY_AGENT.platforms.bugcrowd.httpx") as mock_httpx:
            mock_httpx.get.side_effect = self._make_httpx_error()
            with caplog.at_level(logging.WARNING):
                result = adapter.get_report_status("123")

        assert result == ReportStatus.PENDING
        assert any("Connection refused" in r.getMessage() for r in caplog.records)

    def test_intigriti_list_reports_logs_warning(self, caplog: pytest.LogCaptureFixture) -> None:
        from BUGBOUNTY_AGENT.platforms.intigriti import IntigritiAdapter

        adapter = IntigritiAdapter(client_id="cid", client_secret="csecret")
        with patch.object(adapter, "_get_access_token", return_value="tok"):
            with patch("BUGBOUNTY_AGENT.platforms.intigriti.httpx") as mock_httpx:
                mock_httpx.get.side_effect = self._make_httpx_error()
                with caplog.at_level(logging.WARNING):
                    result = adapter.list_reports("prog")

        assert result == []
        assert any("Connection refused" in r.getMessage() for r in caplog.records)

    def test_intigriti_get_report_status_logs_warning(self, caplog: pytest.LogCaptureFixture) -> None:
        from BUGBOUNTY_AGENT.platforms.intigriti import IntigritiAdapter

        adapter = IntigritiAdapter(client_id="cid", client_secret="csecret")
        with patch.object(adapter, "_get_access_token", return_value="tok"):
            with patch("BUGBOUNTY_AGENT.platforms.intigriti.httpx") as mock_httpx:
                mock_httpx.get.side_effect = self._make_httpx_error()
                with caplog.at_level(logging.WARNING):
                    result = adapter.get_report_status("123")

        assert result == ReportStatus.PENDING
        assert any("Connection refused" in r.getMessage() for r in caplog.records)

    def test_yeswehack_list_reports_logs_warning(self, caplog: pytest.LogCaptureFixture) -> None:
        from BUGBOUNTY_AGENT.platforms.yeswehack import YesWeHackAdapter

        adapter = YesWeHackAdapter(token="tok")
        with patch("BUGBOUNTY_AGENT.platforms.yeswehack.httpx") as mock_httpx:
            mock_httpx.get.side_effect = self._make_httpx_error()
            with caplog.at_level(logging.WARNING):
                result = adapter.list_reports("prog")

        assert result == []
        assert any("Connection refused" in r.getMessage() for r in caplog.records)

    def test_yeswehack_get_report_status_logs_warning(self, caplog: pytest.LogCaptureFixture) -> None:
        from BUGBOUNTY_AGENT.platforms.yeswehack import YesWeHackAdapter

        adapter = YesWeHackAdapter(token="tok")
        with patch("BUGBOUNTY_AGENT.platforms.yeswehack.httpx") as mock_httpx:
            mock_httpx.get.side_effect = self._make_httpx_error()
            with caplog.at_level(logging.WARNING):
                result = adapter.get_report_status("123")

        assert result == ReportStatus.PENDING
        assert any("Connection refused" in r.getMessage() for r in caplog.records)
