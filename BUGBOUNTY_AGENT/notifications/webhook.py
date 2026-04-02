"""Webhook notifications for Slack and Discord."""

from __future__ import annotations

import ipaddress
import logging
import socket
from typing import Any
from urllib.parse import urlparse

logger = logging.getLogger(__name__)

try:
    import requests as _requests
except ImportError:
    _requests = None  # type: ignore[assignment]

_ALLOWED_DOMAINS = frozenset({
    "hooks.slack.com",
    "discord.com",
    "discordapp.com",
})


def _validate_webhook_url(url: str, label: str) -> None:
    """Validate that a webhook URL is safe: HTTPS, allowlisted domain, no private IPs."""
    if not url:
        return  # empty = disabled, that's fine

    parsed = urlparse(url)

    # Require HTTPS
    if parsed.scheme != "https":
        raise ValueError(
            f"{label} webhook URL must use HTTPS (got {parsed.scheme!r})"
        )

    hostname = parsed.hostname or ""

    # Check for IP-based URLs (block private/reserved ranges)
    try:
        addr = ipaddress.ip_address(hostname)
        if addr.is_private or addr.is_loopback or addr.is_reserved or addr.is_link_local:
            raise ValueError(
                f"{label} webhook URL blocked: private/reserved IP address {hostname}"
            )
    except ValueError as exc:
        # Re-raise our own ValueError, but not the ipaddress parse error
        if "blocked" in str(exc) or "HTTPS" in str(exc):
            raise
        # hostname is not an IP literal — check domain allowlist
        pass

    # Domain allowlist check (only for non-IP hostnames)
    try:
        ipaddress.ip_address(hostname)
        # If we reach here, it's a public IP — still reject (must use allowlisted domain)
        raise ValueError(
            f"{label} webhook URL must use an allowlisted domain, not an IP address"
        )
    except ValueError as exc:
        if "allowlisted" in str(exc) or "blocked" in str(exc) or "HTTPS" in str(exc):
            raise
        # Not an IP — check domain
        if not any(hostname == d or hostname.endswith(f".{d}") for d in _ALLOWED_DOMAINS):
            raise ValueError(
                f"{label} webhook URL domain {hostname!r} is not in the allowlist. "
                f"Allowed: {', '.join(sorted(_ALLOWED_DOMAINS))}"
            ) from None

    # Resolve hostname and check for private IPs (DNS rebinding protection)
    try:
        for info in socket.getaddrinfo(hostname, None):
            resolved_ip = info[4][0]
            addr = ipaddress.ip_address(resolved_ip)
            if addr.is_private or addr.is_loopback or addr.is_reserved or addr.is_link_local:
                raise ValueError(
                    f"{label} webhook URL blocked: {hostname} resolves to private IP {resolved_ip}"
                )
    except socket.gaierror:
        # DNS resolution failure is fine during construction (e.g., tests, offline)
        pass


class WebhookNotifier:
    """Send finding notifications to Slack or Discord webhooks."""

    def __init__(self, slack_url: str = "", discord_url: str = "") -> None:
        _validate_webhook_url(slack_url, "Slack")
        _validate_webhook_url(discord_url, "Discord")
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
