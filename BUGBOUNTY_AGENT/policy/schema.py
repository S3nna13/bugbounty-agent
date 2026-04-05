"""Scope manifest schema (YAML/JSON) for PolicyEngine."""

from __future__ import annotations

import logging
import re
from ipaddress import ip_address, ip_network
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, Field, field_validator

logger = logging.getLogger(__name__)

# Try Rust extension first (ReDoS-proof, faster), fall back to Python
try:
    from bb_scope import host_in_scope as _rust_host_in_scope
    from bb_scope import url_in_scope as _rust_url_in_scope
    _USE_RUST_SCOPE = True
except ImportError:
    _USE_RUST_SCOPE = False


class RateLimits(BaseModel):
    requests_per_second: float = Field(default=2.0, ge=0.1, le=1000.0)
    max_concurrent_tools: int = Field(default=2, ge=1, le=32)


class ScopeManifest(BaseModel):
    """Written authorization scope — deny-by-default for anything not listed."""

    name: str = Field(..., description="Engagement label for audit logs")
    engagement_profile: Literal["web", "api"] = Field(
        default="web",
        description="web=typical app; api=REST/OpenAPI-focused tagging and flows",
    )
    openapi_url: str | None = Field(
        default=None,
        description="Optional OpenAPI/Swagger URL for API engagements (audit/reference)",
    )
    openapi_path: str | None = Field(
        default=None,
        description="Optional local path to openapi.json / swagger.yaml",
    )
    program_url: str | None = Field(default=None, description="Bug bounty / VDP URL")
    domains: list[str] = Field(default_factory=list, description="Allowlisted bare domains")
    hosts: list[str] = Field(default_factory=list, description="Additional FQDNs or IPs")
    cidrs: list[str] = Field(default_factory=list, description="Allowlisted CIDRs (optional)")
    out_of_scope_patterns: list[str] = Field(
        default_factory=list, description="Regex patterns treated as OOS"
    )
    allow_tools: list[str] = Field(
        default_factory=lambda: [
            "subfinder", "httpx", "dnsx", "katana", "naabu", "nuclei",
            "semgrep", "trivy", "gitleaks", "zap",
            # v5 recon additions
            "gau", "arjun", "gowitness",
            # v5 scan additions
            "dalfox", "sqlmap", "graphql-cop", "trufflehog",
        ],
        description="Tool names the orchestrator may invoke",
    )
    # Threat intelligence enrichment flags (opt-in, require API keys in env)
    threat_intel_enabled: bool = Field(
        default=False,
        description="Enable external threat intel enrichment for findings",
    )
    shodan_enabled: bool = Field(
        default=False,
        description="Enrich IP-based findings with Shodan data (requires SHODAN_API_KEY)",
    )
    virustotal_enabled: bool = Field(
        default=False,
        description="Enrich domain findings with VirusTotal reputation (requires VT_API_KEY)",
    )
    censys_enabled: bool = Field(
        default=False,
        description="Enrich IP findings with Censys data (requires CENSYS_API_ID/SECRET)",
    )
    nuclei_tags_allowlist: list[str] = Field(
        default_factory=lambda: ["tech", "discovery", "misconfiguration"],
        description="Nuclei template tags permitted (empty = use severity only)",
    )
    nuclei_severities: list[str] = Field(
        default_factory=lambda: ["info", "low", "medium", "high", "critical"],
    )
    scan_mode: Literal["passive_safe", "active_approved"] = Field(
        default="passive_safe",
        description="active_approved requires CLI --approve-active-scan for full Nuclei posture",
    )
    approval_ref: str | None = Field(
        default=None,
        description="Optional program ticket or written consent reference for audit",
    )
    nuclei_exclude_tags: list[str] = Field(
        default_factory=list,
        description="Extra Nuclei -etags excludes (merged with passive-safe defaults)",
    )
    rate_limits: RateLimits = Field(default_factory=RateLimits)
    max_engagement_runtime_seconds: int = Field(default=3600, ge=60, le=86400)
    autonomous_mode: bool = Field(default=False)
    time_budget_sec: int = Field(default=3600)
    max_agent_iterations: int = Field(default=50)
    allow_poc_generation: bool = Field(default=False)
    platform: str | None = Field(default=None)
    program_handle: str | None = Field(default=None)
    # v5 recon flags
    bbot_enabled: bool = Field(default=False, description="Use BBOT as primary recon engine")
    chaos_enabled: bool = Field(default=False, description="Fetch subdomains from ProjectDiscovery Chaos API")
    certstream_enabled: bool = Field(default=False, description="Live cert transparency monitoring")
    # v5 scan flags
    xss_enabled: bool = Field(default=False, description="Run Dalfox XSS scanner (active_approved only)")
    sqli_enabled: bool = Field(default=False, description="Run sqlmap SQL injection scanner (active_approved only)")
    sqli_level: int = Field(default=2, ge=1, le=3, description="sqlmap --level cap (max 3)")
    sqli_risk: int = Field(default=2, ge=1, le=3, description="sqlmap --risk cap (max 3)")
    graphql_enabled: bool = Field(default=False, description="Run graphql-cop + InQL on detected GraphQL endpoints")
    # v5 intel flags
    nvd_enabled: bool = Field(default=False, description="Enrich findings with NVD CVE data")
    epss_enabled: bool = Field(default=False, description="Enrich findings with EPSS exploitation probability")
    kev_enabled: bool = Field(default=False, description="Flag findings with CVEs in CISA KEV catalog")
    cmdi_enabled: bool = Field(default=False, description="Run Commix command injection scanner (active_approved only)")
    ssti_enabled: bool = Field(default=False, description="Run tplmap SSTI scanner (active_approved only)")
    crlf_enabled: bool = Field(default=False, description="Run CRLFuzz CRLF injection scanner")
    cors_enabled: bool = Field(default=False, description="Run Corsy CORS misconfiguration scanner")
    jwt_enabled: bool = Field(default=False, description="Run jwt_tool JWT testing")
    smuggling_enabled: bool = Field(default=False, description="Run Smuggler HTTP request smuggling detector (active_approved only)")
    ssrf_enabled: bool = Field(default=False, description="Run SSRFmap SSRF scanner (active_approved only)")
    fuzz_enabled: bool = Field(default=False, description="Run ffuf content discovery")
    nikto_enabled: bool = Field(default=False, description="Run Nikto web server scanner")
    cloud_enum_enabled: bool = Field(default=False, description="Run S3Scanner cloud bucket enumeration")
    tls_enabled: bool = Field(default=False, description="Run testssl.sh TLS/SSL configuration analysis")
    kill_switch_file: str | None = Field(
        default=None,
        description="If this path exists, PolicyEngine denies all tool calls",
    )

    @field_validator("domains", "hosts")
    @classmethod
    def _strip_entries(cls, v: list[str]) -> list[str]:
        return [x.strip().lower() for x in v if x and x.strip()]

    @classmethod
    def from_yaml(cls, path: str | Path) -> ScopeManifest:
        raw = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise ValueError("Scope file must parse to a mapping")
        return cls.model_validate(raw)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ScopeManifest:
        return cls.model_validate(data)


_OOS_PATTERN_CACHE: dict[tuple[str, ...], list[re.Pattern]] = {}


def _compiled_oos_patterns(patterns: tuple[str, ...]) -> list[re.Pattern]:
    """Compile and cache out_of_scope_patterns regex (module-level cache)."""
    if patterns not in _OOS_PATTERN_CACHE:
        compiled: list[re.Pattern] = []
        for p in patterns:
            try:
                compiled.append(re.compile(p, re.IGNORECASE))
            except re.error as exc:
                logger.warning("invalid_oos_pattern pattern=%r error=%s", p, exc)
        _OOS_PATTERN_CACHE[patterns] = compiled
    return _OOS_PATTERN_CACHE[patterns]


def _is_ip(host: str) -> bool:
    """Check if host is an IP address (v4 or v6) without splitting on ':'."""
    try:
        ip_address(host)
        return True
    except ValueError:
        return False


def _strip_port(host: str) -> str:
    """Strip port from host, handling IPv6 bracket notation correctly."""
    # Handle [::1]:8080 style
    if host.startswith("["):
        bracket_end = host.find("]")
        if bracket_end != -1:
            return host[1:bracket_end]
        return host[1:]  # malformed but best-effort
    # Only strip port for non-IPv6 bare addresses
    try:
        addr = ip_address(host)
        # It's a valid IP with no port — return as-is
        return str(addr)
    except ValueError:
        pass
    # Not a valid IP — safe to split on last ':' for host:port
    if ":" in host and not host.count(":") > 1:
        return host.rsplit(":", 1)[0]
    return host


def host_in_scope(manifest: ScopeManifest, host: str) -> bool:
    """Return True if host is covered by domains/hosts/cidrs (simple check)."""
    if _USE_RUST_SCOPE:
        return _rust_host_in_scope(
            list(manifest.domains), list(manifest.hosts),
            list(manifest.cidrs), list(manifest.out_of_scope_patterns), host
        )
    h = _strip_port(host).lower()

    # Check out_of_scope_patterns FIRST — if host matches any, deny immediately
    for compiled in _compiled_oos_patterns(tuple(manifest.out_of_scope_patterns)):
        if compiled.search(h):
            return False

    if h in {x.lower() for x in manifest.hosts}:
        return True
    for d in manifest.domains:
        if h == d or h.endswith("." + d):
            return True

    # CIDR membership check (supports both IPv4 and IPv6)
    for cidr in manifest.cidrs:
        try:
            if ip_address(h) in ip_network(cidr, strict=False):
                return True
        except ValueError:
            continue

    return False


def url_in_scope(manifest: ScopeManifest, url: str) -> bool:
    """Best-effort URL scope check."""
    if _USE_RUST_SCOPE:
        return _rust_url_in_scope(
            list(manifest.domains), list(manifest.hosts),
            list(manifest.cidrs), list(manifest.out_of_scope_patterns), url
        )
    from urllib.parse import urlparse

    try:
        u = urlparse(url if "://" in url else f"https://{url}")
        host = (u.hostname or "").lower()
    except Exception:
        return False
    if not host:
        return False
    # M1: Only allow http, https, ws, wss schemes
    if u.scheme not in ("http", "https", "ws", "wss"):
        return False
    if not host_in_scope(manifest, host):
        return False
    path = u.path or "/"
    for compiled in _compiled_oos_patterns(tuple(manifest.out_of_scope_patterns)):
        if compiled.search(f"{host}{path}"):
            return False
    return True
