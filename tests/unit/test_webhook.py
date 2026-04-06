"""Tests for WebhookNotifier (Slack and Discord)."""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from BUGBOUNTY_AGENT.notifications.webhook import WebhookNotifier


@pytest.fixture
def mock_finding():
    return SimpleNamespace(
        title="SQL Injection in /login",
        severity_guess="critical",
        description="User input is passed directly to SQL query without sanitization.",
    )


class TestNotifyCriticalFinding:
    def test_sends_slack_notification(self, mock_finding):
        notifier = WebhookNotifier(slack_url="https://hooks.slack.com/test")
        mock_resp = MagicMock(status_code=200)
        with patch("BUGBOUNTY_AGENT.notifications.webhook._requests") as mock_req:
            mock_req.post.return_value = mock_resp
            notifier.notify_critical_finding(mock_finding)
            mock_req.post.assert_called_once()
            call_args = mock_req.post.call_args
            assert call_args[0][0] == "https://hooks.slack.com/test"
            payload = call_args[1]["json"]
            assert "SQL Injection" in payload["text"]
            assert "critical" in payload["text"]

    def test_sends_discord_notification(self, mock_finding):
        notifier = WebhookNotifier(discord_url="https://discord.com/api/webhooks/test")
        mock_resp = MagicMock(status_code=204)
        with patch("BUGBOUNTY_AGENT.notifications.webhook._requests") as mock_req:
            mock_req.post.return_value = mock_resp
            notifier.notify_critical_finding(mock_finding)
            mock_req.post.assert_called_once()
            call_args = mock_req.post.call_args
            assert call_args[0][0] == "https://discord.com/api/webhooks/test"
            payload = call_args[1]["json"]
            assert "SQL Injection" in payload["content"]

    def test_sends_both_when_configured(self, mock_finding):
        notifier = WebhookNotifier(
            slack_url="https://hooks.slack.com/test",
            discord_url="https://discord.com/api/webhooks/test",
        )
        mock_resp = MagicMock(status_code=200)
        with patch("BUGBOUNTY_AGENT.notifications.webhook._requests") as mock_req:
            mock_req.post.return_value = mock_resp
            notifier.notify_critical_finding(mock_finding)
            assert mock_req.post.call_count == 2

    def test_no_urls_sends_nothing(self, mock_finding):
        notifier = WebhookNotifier()
        with patch("BUGBOUNTY_AGENT.notifications.webhook._requests") as mock_req:
            notifier.notify_critical_finding(mock_finding)
            mock_req.post.assert_not_called()

    def test_handles_missing_attributes(self):
        notifier = WebhookNotifier(slack_url="https://hooks.slack.com/test")
        bare_obj = SimpleNamespace()
        mock_resp = MagicMock(status_code=200)
        with patch("BUGBOUNTY_AGENT.notifications.webhook._requests") as mock_req:
            mock_req.post.return_value = mock_resp
            notifier.notify_critical_finding(bare_obj)
            mock_req.post.assert_called_once()

    def test_slack_error_logged_not_raised(self, mock_finding):
        notifier = WebhookNotifier(slack_url="https://hooks.slack.com/test")
        with patch("BUGBOUNTY_AGENT.notifications.webhook._requests") as mock_req:
            mock_req.post.side_effect = ConnectionError("network down")
            # Should not raise
            notifier.notify_critical_finding(mock_finding)


class TestNotifyEngagementComplete:
    def test_sends_summary(self):
        notifier = WebhookNotifier(slack_url="https://hooks.slack.com/test")
        mock_resp = MagicMock(status_code=200)
        summary = {"total_findings": 5, "critical": 2, "high": 1}
        with patch("BUGBOUNTY_AGENT.notifications.webhook._requests") as mock_req:
            mock_req.post.return_value = mock_resp
            notifier.notify_engagement_complete("abcd1234-5678", summary)
            payload = mock_req.post.call_args[1]["json"]
            assert "abcd1234" in payload["text"]
            assert "5 findings" in payload["text"]
            assert "2 critical" in payload["text"]

    def test_discord_engagement_complete(self):
        notifier = WebhookNotifier(discord_url="https://discord.com/api/webhooks/test")
        mock_resp = MagicMock(status_code=204)
        summary = {"total_findings": 3, "critical": 0, "high": 1}
        with patch("BUGBOUNTY_AGENT.notifications.webhook._requests") as mock_req:
            mock_req.post.return_value = mock_resp
            notifier.notify_engagement_complete("eeee1111-2222", summary)
            payload = mock_req.post.call_args[1]["json"]
            assert "eeee1111" in payload["content"]


class TestRequestsNotInstalled:
    def test_slack_warns_when_requests_missing(self, mock_finding):
        notifier = WebhookNotifier(slack_url="https://hooks.slack.com/test")
        with patch("BUGBOUNTY_AGENT.notifications.webhook._requests", None):
            # Should not raise, just log a warning
            notifier.notify_critical_finding(mock_finding)

    def test_discord_warns_when_requests_missing(self, mock_finding):
        notifier = WebhookNotifier(discord_url="https://discord.com/api/webhooks/test")
        with patch("BUGBOUNTY_AGENT.notifications.webhook._requests", None):
            notifier.notify_critical_finding(mock_finding)
