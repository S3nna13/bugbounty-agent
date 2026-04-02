"""Webhook notifications for Slack and Discord."""

from __future__ import annotations

import json
import logging
from typing import Any

logger = logging.getLogger(__name__)

try:
    import requests as _requests
except ImportError:
    _requests = None  # type: ignore[assignment]


class WebhookNotifier:
    """Send finding notifications to Slack or Discord webhooks."""

    def __init__(self, slack_url: str = "", discord_url: str = "") -> None:
        self.slack_url = slack_url
        self.discord_url = discord_url

    def notify_critical_finding(self, finding: Any) -> None:
        """Send a notification for a critical/high severity finding."""
        title = getattr(finding, "title", "Unknown Finding")
        severity = getattr(finding, "severity_guess", "unknown")
        desc = getattr(finding, "description", "")[:200]

        if self.slack_url:
            self._send_slack({
                "text": f":rotating_light: *Critical Finding*\n*{title}*\nSeverity: {severity}\n{desc}"
            })
        if self.discord_url:
            self._send_discord({
                "content": f"**Critical Finding**\n**{title}**\nSeverity: {severity}\n{desc}"
            })

    def notify_engagement_complete(self, engagement_id: str, summary: dict) -> None:
        """Send a notification when an engagement finishes."""
        total = summary.get("total_findings", 0)
        critical = summary.get("critical", 0)
        high = summary.get("high", 0)

        msg = f"Engagement {engagement_id[:8]} complete: {total} findings ({critical} critical, {high} high)"

        if self.slack_url:
            self._send_slack({"text": f":white_check_mark: {msg}"})
        if self.discord_url:
            self._send_discord({"content": msg})

    def _send_slack(self, payload: dict) -> None:
        if _requests is None:
            logger.warning("requests not installed, cannot send Slack notification")
            return
        try:
            resp = _requests.post(self.slack_url, json=payload, timeout=10)
            if resp.status_code != 200:
                logger.warning("slack_webhook_failed status=%d", resp.status_code)
        except Exception as exc:
            logger.warning("slack_webhook_error: %s", exc)

    def _send_discord(self, payload: dict) -> None:
        if _requests is None:
            logger.warning("requests not installed, cannot send Discord notification")
            return
        try:
            resp = _requests.post(self.discord_url, json=payload, timeout=10)
            if resp.status_code not in (200, 204):
                logger.warning("discord_webhook_failed status=%d", resp.status_code)
        except Exception as exc:
            logger.warning("discord_webhook_error: %s", exc)
