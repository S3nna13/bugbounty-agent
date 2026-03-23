"""Scope manifest schema (YAML/JSON) for PolicyEngine."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field, field_validator


class RateLimits(BaseModel):
    requests_per_second: float = Field(default=2.0, ge=0.1, le=1000.0)
    max_concurrent_tools: int = Field(default=2, ge=1, le=32)


class ScopeManifest(BaseModel):
    """Written authorization scope — deny-by-default for anything not listed."""

    name: str = Field(..., description="Engagement label for audit logs")
    program_url: str | None = Field(default=None, description="Bug bounty / VDP URL")
    domains: list[str] = Field(default_factory=list, description="Allowlisted bare domains")
    hosts: list[str] = Field(default_factory=list, description="Additional FQDNs or IPs")
    cidrs: list[str] = Field(default_factory=list, description="Allowlisted CIDRs (optional)")
    out_of_scope_patterns: list[str] = Field(
        default_factory=list, description="Regex patterns treated as OOS"
    )
    allow_tools: list[str] = Field(
        default_factory=lambda: [
            "subfinder",
            "httpx",
            "katana",
            "nuclei",
            "semgrep",
            "trivy",
        ],
        description="Tool names the orchestrator may invoke",
    )
    nuclei_tags_allowlist: list[str] = Field(
        default_factory=lambda: ["tech", "discovery", "misconfiguration"],
        description="Nuclei template tags permitted (empty = use severity only)",
    )
    nuclei_severities: list[str] = Field(
        default_factory=lambda: ["info", "low", "medium", "high", "critical"],
    )
    rate_limits: RateLimits = Field(default_factory=RateLimits)
    max_engagement_runtime_seconds: int = Field(default=3600, ge=60, le=86400)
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


def host_in_scope(manifest: ScopeManifest, host: str) -> bool:
    """Return True if host is covered by domains/hosts/cidrs (simple check)."""
    h = host.lower().split(":")[0]
    if h in {x.lower() for x in manifest.hosts}:
        return True
    for d in manifest.domains:
        if h == d or h.endswith("." + d):
            return True
    # CIDR check omitted for MVP — require explicit host listing for IPs
    if h in {c.split("/")[0] for c in manifest.cidrs}:
        return True
    return False


def url_in_scope(manifest: ScopeManifest, url: str) -> bool:
    """Best-effort URL scope check."""
    from urllib.parse import urlparse

    try:
        u = urlparse(url if "://" in url else f"https://{url}")
        host = (u.hostname or "").lower()
    except Exception:
        return False
    if not host:
        return False
    if not host_in_scope(manifest, host):
        return False
    path = u.path or "/"
    for pat in manifest.out_of_scope_patterns:
        try:
            if re.search(pat, f"{host}{path}"):
                return False
        except re.error:
            continue
    return True
