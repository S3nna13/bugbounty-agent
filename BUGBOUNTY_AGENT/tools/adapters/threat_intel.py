"""Threat intelligence enrichment adapters.

Integrates Shodan, VirusTotal, and Censys APIs to enrich findings with
external context. All API keys are read from environment variables.
All lookups are scope-validated before any external call is made.
Every query is audited.

Install: pip install 'bugbounty-agent[threat-intel]'
"""

from __future__ import annotations

import ipaddress
import logging
import os
from typing import Any

from BUGBOUNTY_AGENT.evidence.models import FindingRecord
from BUGBOUNTY_AGENT.policy.engine import PolicyEngine

logger = logging.getLogger(__name__)


def _is_globally_routable(ip_str: str) -> bool:
    """Return True only if ip_str is a globally routable IP address."""
    try:
        ip = ipaddress.ip_address(ip_str)
        return not (ip.is_private or ip.is_loopback or ip.is_link_local or
                    ip.is_multicast or ip.is_reserved or ip.is_unspecified)
    except ValueError:
        return False


# ---------------------------------------------------------------------------
# Individual provider wrappers
# ---------------------------------------------------------------------------


def shodan_host_info(ip: str) -> dict[str, Any] | None:
    """Query Shodan for host intelligence.

    Requires SHODAN_API_KEY environment variable.
    Returns None if key missing or on any error.
    """
    if not _is_globally_routable(ip):
        raise ValueError(
            f"IP {ip!r} is not globally routable; refusing to query Shodan."
        )
    api_key = os.environ.get("SHODAN_API_KEY", "")
    if not api_key:
        return None
    try:
        import shodan

        api = shodan.Shodan(api_key)
        result = _shodan_lookup(api, ip)
        return {
            "ports": result.get("ports", []),
            "vulns": list(result.get("vulns", {}).keys()),
            "org": result.get("org", ""),
            "isp": result.get("isp", ""),
            "country": result.get("country_name", ""),
            "os": result.get("os", ""),
            "tags": result.get("tags", []),
        }
    except ImportError:
        return None
    except Exception:
        return None


def _shodan_lookup(api: Any, ip: str) -> dict[str, Any]:
    """Internal Shodan lookup with tenacity retry if available."""
    try:
        import requests
        from tenacity import retry, retry_if_exception_type, stop_after_attempt, wait_exponential

        @retry(
            stop=stop_after_attempt(3),
            wait=wait_exponential(multiplier=1, min=2, max=30),
            retry=retry_if_exception_type((requests.Timeout, requests.ConnectionError)),
        )
        def _do_lookup() -> dict[str, Any]:
            return api.host(ip)

        return _do_lookup()
    except ImportError:
        return api.host(ip)


def virustotal_domain_report(domain: str) -> dict[str, Any] | None:
    """Query VirusTotal for domain reputation.

    Requires VT_API_KEY environment variable.
    Returns None if key missing or on any error.
    """
    api_key = os.environ.get("VT_API_KEY", "")
    if not api_key:
        return None
    try:
        import vt

        client = vt.Client(api_key)
        try:
            result = _vt_lookup(client, domain, api_key=api_key)
            attrs = result.get("attributes", {}) if isinstance(result, dict) else {}
            stats = attrs.get("last_analysis_stats", {})
            return {
                "malicious": stats.get("malicious", 0),
                "suspicious": stats.get("suspicious", 0),
                "harmless": stats.get("harmless", 0),
                "reputation": attrs.get("reputation", 0),
                "categories": attrs.get("categories", {}),
            }
        finally:
            client.close()
    except ImportError:
        return None
    except Exception:
        return None


def _vt_lookup(client: Any, domain: str, *, api_key: str = "") -> dict[str, Any]:
    """Internal VT lookup with tenacity retry if available.

    Args:
        client: vt.Client instance (used as fallback).
        domain: Domain to look up.
        api_key: Explicit API key for direct HTTP requests. Avoids accessing
            private SDK attributes.
    """
    if not api_key:
        # Fall back to vt-py client directly (no HTTP request)
        obj = client.get_object(f"/domains/{domain}")
        return {"attributes": obj.to_dict()} if hasattr(obj, "to_dict") else {}
    try:
        import requests
        from tenacity import retry, stop_after_attempt, wait_exponential

        @retry(
            stop=stop_after_attempt(3),
            wait=wait_exponential(multiplier=1, min=2, max=30),
        )
        def _do_lookup() -> dict[str, Any]:
            url = f"https://www.virustotal.com/api/v3/domains/{domain}"
            resp = requests.get(url, headers={"x-apikey": api_key}, timeout=30)
            resp.raise_for_status()
            return resp.json().get("data", {})

        return _do_lookup()
    except ImportError:
        # Fall back to vt-py client directly
        obj = client.get_object(f"/domains/{domain}")
        return {"attributes": obj.to_dict()} if hasattr(obj, "to_dict") else {}


def censys_host_search(ip: str) -> dict[str, Any] | None:
    """Query Censys for host intelligence.

    Requires CENSYS_API_ID and CENSYS_API_SECRET environment variables.
    Returns None if keys missing or on any error.
    """
    if not _is_globally_routable(ip):
        raise ValueError(
            f"IP {ip!r} is not globally routable; refusing to query Censys."
        )
    api_id = os.environ.get("CENSYS_API_ID", "")
    api_secret = os.environ.get("CENSYS_API_SECRET", "")
    if not api_id or not api_secret:
        return None
    try:
        from censys.search import CensysHosts

        h = CensysHosts(api_id=api_id, api_secret=api_secret)
        result = _censys_lookup(h, ip)
        services = result.get("services", [])
        return {
            "services": [
                {
                    "port": svc.get("port"),
                    "protocol": svc.get("transport_protocol"),
                    "service_name": svc.get("service_name"),
                }
                for svc in services[:20]
            ],
            "autonomous_system": result.get("autonomous_system", {}).get("name", ""),
            "country": result.get("location", {}).get("country", ""),
        }
    except ImportError:
        return None
    except Exception:
        return None


def _censys_lookup(client: Any, ip: str) -> dict[str, Any]:
    """Internal Censys lookup with tenacity retry if available."""
    try:
        import requests
        from tenacity import retry, retry_if_exception_type, stop_after_attempt, wait_exponential

        @retry(
            stop=stop_after_attempt(3),
            wait=wait_exponential(multiplier=1, min=2, max=30),
            retry=retry_if_exception_type((requests.Timeout, requests.ConnectionError)),
        )
        def _do_lookup() -> dict[str, Any]:
            return client.view(ip)

        return _do_lookup()
    except (ImportError, TypeError):
        return client.view(ip)


# ---------------------------------------------------------------------------
# Finding enrichment
# ---------------------------------------------------------------------------


def enrich_finding(
    finding: FindingRecord,
    policy: PolicyEngine,
    audit: Any | None = None,
    engagement_id: str = "",
) -> FindingRecord:
    """Enrich a finding with threat intelligence from external providers.

    Only enriches if:
    1. The finding has a recognizable host in its raw data
    2. That host passes policy.allow_target_host()

    Merges enrichment data into finding.raw["threat_intel"].
    Audits each external query if audit is provided.
    """
    raw = dict(finding.raw)
    host = _extract_host_from_finding(finding)
    if not host:
        return finding

    # Scope check before any external call
    decision = policy.allow_target_host(host)
    if not decision.allowed:
        return finding

    if audit and engagement_id:
        audit.append(
            "threat_intel_enrichment_start",
            {"finding_id": finding.id, "host": host, "engagement_id": engagement_id},
        )

    threat_intel: dict[str, Any] = {}

    # Shodan (IP-based)
    if _looks_like_ip(host):
        shodan_data = shodan_host_info(host)
        if shodan_data:
            threat_intel["shodan"] = shodan_data
            if audit and engagement_id:
                audit.append(
                    "threat_intel_query",
                    {"provider": "shodan", "host": host, "engagement_id": engagement_id},
                )

        censys_data = censys_host_search(host)
        if censys_data:
            threat_intel["censys"] = censys_data
            if audit and engagement_id:
                audit.append(
                    "threat_intel_query",
                    {"provider": "censys", "host": host, "engagement_id": engagement_id},
                )
    else:
        # Domain-based
        vt_data = virustotal_domain_report(host)
        if vt_data:
            threat_intel["virustotal"] = vt_data
            if audit and engagement_id:
                audit.append(
                    "threat_intel_query",
                    {"provider": "virustotal", "host": host, "engagement_id": engagement_id},
                )

    if threat_intel:
        raw["threat_intel"] = threat_intel

    return FindingRecord(
        id=finding.id,
        engagement_id=finding.engagement_id,
        title=finding.title,
        description=finding.description,
        cwe_ids=finding.cwe_ids,
        severity_guess=finding.severity_guess,
        status=finding.status,
        evidence_ids=finding.evidence_ids,
        raw=raw,
    )


def _extract_host_from_finding(finding: FindingRecord) -> str:
    """Try to extract a host/IP from a finding's raw data or description."""
    raw = finding.raw or {}
    # Nuclei findings have "matched-at" or similar URL fields
    for key in ("matched-at", "host", "url", "target"):
        val = raw.get(key, "")
        if isinstance(val, str) and val:
            return _strip_to_host(val)
    # Try description
    import re
    urls = re.findall(r"https?://([a-zA-Z0-9._-]+)", finding.description)
    if urls:
        return urls[0]
    return ""


def _strip_to_host(url: str) -> str:
    """Extract bare host from a URL string."""
    import re
    m = re.match(r"https?://([^/:#?]+)", url)
    if m:
        return m.group(1)
    return url.split(":")[0].strip("/")


def _looks_like_ip(host: str) -> bool:
    """Return True if host looks like an IP address (IPv4 or IPv6)."""
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False
