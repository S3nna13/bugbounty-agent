"""Shared input validators for tool adapters."""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlparse

_DOMAIN_RE = re.compile(
    r"^[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?"
    r"(\.[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?)*$"
)
_PORTS_RE = re.compile(r"^(top-\d+|\d+(-\d+)?(,\d+(-\d+)?)*)$")


def validate_domain(domain: str) -> str:
    """Validate and return a sanitized domain string.

    Requires at least one dot (rejects single-label names like 'localhost').
    """
    d = domain.strip().lower()
    if not d or "." not in d:
        raise ValueError(f"Invalid domain (no TLD): {domain!r}")
    if not _DOMAIN_RE.match(d):
        raise ValueError(f"Invalid domain format: {domain!r}")
    if len(d) > 253:
        raise ValueError(f"Domain too long: {len(d)} chars")
    return d


def validate_url(url: str, *, allowed_schemes: tuple[str, ...] = ("http", "https")) -> str:
    """Validate a URL for safe external use.

    Rejects non-HTTP schemes and private/loopback IPs (SSRF prevention).
    """
    parsed = urlparse(url)
    if parsed.scheme not in allowed_schemes:
        raise ValueError(f"Invalid URL scheme: {parsed.scheme!r}")
    if not parsed.hostname:
        raise ValueError(f"URL has no hostname: {url!r}")
    # Block private IPs (SSRF prevention)
    try:
        ip = ipaddress.ip_address(parsed.hostname)
        if ip.is_private or ip.is_loopback or ip.is_link_local:
            raise ValueError(f"URL targets private/loopback IP: {parsed.hostname}")
    except ValueError as exc:
        if "private" in str(exc) or "loopback" in str(exc):
            raise
        # Not an IP literal — hostname is fine
    return url


def validate_ports(ports: str) -> str:
    """Validate a port specification string.

    Accepts: 'top-100', '80', '80-443', '80,443,8080', '80-100,443,8000-9000'.
    Rejects anything with shell metacharacters or unexpected format.
    """
    p = ports.strip()
    if not _PORTS_RE.match(p):
        raise ValueError(f"Invalid ports format: {ports!r}")
    return p
