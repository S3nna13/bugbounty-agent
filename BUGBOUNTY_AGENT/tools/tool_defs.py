"""Unified tool definitions — single source of truth for tool registration.

Every tool is defined once here. The allowlist, registry, and schema flags
are all derived from these definitions.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Literal


@dataclass(frozen=True)
class ToolDef:
    """Complete tool definition."""
    name: str
    binary: str  # Binary name on PATH
    capabilities: frozenset[str]  # network, disk, destructive
    description: str
    scan_mode: Literal["passive", "active"] = "passive"
    default_allowed: bool = False  # In default allow_tools list
    manifest_flag: str | None = None  # e.g. "xss_enabled" — None = always available when in allow_tools


# All tool definitions
TOOL_DEFS: dict[str, ToolDef] = {
    # --- Original tools (always default-allowed) ---
    "subfinder": ToolDef("subfinder", "subfinder", frozenset({"network"}), "Passive subdomain enumeration", default_allowed=True),
    "httpx": ToolDef("httpx", "httpx", frozenset({"network"}), "HTTP probing and tech detection", default_allowed=True),
    "dnsx": ToolDef("dnsx", "dnsx", frozenset({"network"}), "DNS resolution and record enumeration", default_allowed=True),
    "katana": ToolDef("katana", "katana", frozenset({"network"}), "Web crawling", default_allowed=True),
    "naabu": ToolDef("naabu", "naabu", frozenset({"network"}), "Port scanning", default_allowed=True),
    "nuclei": ToolDef("nuclei", "nuclei", frozenset({"network", "destructive"}), "Template-based vulnerability scanning", default_allowed=True),
    "semgrep": ToolDef("semgrep", "semgrep", frozenset({"disk"}), "Static analysis (SAST)", default_allowed=True),
    "trivy": ToolDef("trivy", "trivy", frozenset({"disk"}), "SCA / misconfiguration scanning", default_allowed=True),
    "gitleaks": ToolDef("gitleaks", "gitleaks", frozenset({"disk"}), "Secret scanning (SARIF)", default_allowed=True),
    "zap": ToolDef("zap", "zap", frozenset({"network"}), "OWASP ZAP passive spider/alerts"),
    "gau": ToolDef("gau", "gau", frozenset({"network"}), "Fetch known URLs from archives", default_allowed=True),
    "arjun": ToolDef("arjun", "arjun", frozenset({"network"}), "HTTP parameter discovery", default_allowed=True),
    "gowitness": ToolDef("gowitness", "gowitness", frozenset({"network", "disk"}), "Web screenshot capture", default_allowed=True),
    "trufflehog": ToolDef("trufflehog", "trufflehog", frozenset({"disk"}), "Secret and credential scanning"),
    "sqlmap": ToolDef("sqlmap", "sqlmap", frozenset({"network", "destructive"}), "SQL injection detection", scan_mode="active", default_allowed=True, manifest_flag="sqli_enabled"),
    "dalfox": ToolDef("dalfox", "dalfox", frozenset({"network", "destructive"}), "XSS vulnerability scanner", scan_mode="active", default_allowed=True, manifest_flag="xss_enabled"),
    "graphql-cop": ToolDef("graphql-cop", "graphql-cop", frozenset({"network"}), "GraphQL security auditing", default_allowed=True, manifest_flag="graphql_enabled"),
    # --- v5 additions ---
    "alterx": ToolDef("alterx", "alterx", frozenset({"network"}), "Subdomain wordlist generation"),
    "wafw00f": ToolDef("wafw00f", "wafw00f", frozenset({"network"}), "WAF detection"),
    "nomore403": ToolDef("nomore403", "nomore403", frozenset({"network"}), "403 bypass automation"),
    "osv-scanner": ToolDef("osv-scanner", "osv-scanner", frozenset({"disk"}), "OSV vulnerability database scanner"),
    "subzy": ToolDef("subzy", "subzy", frozenset({"network"}), "Subdomain takeover detection"),
    "notify": ToolDef("notify", "notify", frozenset({"network"}), "Notification dispatch"),
    "interactsh-client": ToolDef("interactsh-client", "interactsh-client", frozenset({"network"}), "OOB interaction server"),
    "feroxbuster": ToolDef("feroxbuster", "feroxbuster", frozenset({"network"}), "Directory brute-forcing"),
    "schemathesis": ToolDef("schemathesis", "schemathesis", frozenset({"network", "destructive"}), "API fuzzing"),
    "vulnhuntr": ToolDef("vulnhuntr", "vulnhuntr", frozenset({"disk"}), "LLM-powered vulnerability discovery"),
    "uncover": ToolDef("uncover", "uncover", frozenset({"network"}), "Asset discovery via Shodan/Censys/Fofa"),
    "pyshark": ToolDef("pyshark", "pyshark", frozenset({"network"}), "Packet capture and analysis"),
    "nmap": ToolDef("nmap", "nmap", frozenset({"network", "destructive"}), "Network scanning"),
    # --- v6 additions ---
    "commix": ToolDef("commix", "commix", frozenset({"network", "destructive"}), "Command injection detection", scan_mode="active", manifest_flag="cmdi_enabled"),
    "tplmap": ToolDef("tplmap", "tplmap", frozenset({"network", "destructive"}), "SSTI scanner", scan_mode="active", manifest_flag="ssti_enabled"),
    "crlfuzz": ToolDef("crlfuzz", "crlfuzz", frozenset({"network"}), "CRLF injection scanner", scan_mode="active", manifest_flag="crlf_enabled"),
    "corsy": ToolDef("corsy", "corsy", frozenset({"network"}), "CORS misconfiguration scanner", scan_mode="active", manifest_flag="cors_enabled"),
    "jwt_tool": ToolDef("jwt_tool", "jwt_tool", frozenset({"network"}), "JWT security testing", manifest_flag="jwt_enabled"),
    "smuggler": ToolDef("smuggler", "smuggler", frozenset({"network", "destructive"}), "HTTP request smuggling detector", scan_mode="active", manifest_flag="smuggling_enabled"),
    "ssrfmap": ToolDef("ssrfmap", "ssrfmap", frozenset({"network", "destructive"}), "SSRF testing", scan_mode="active", manifest_flag="ssrf_enabled"),
    "ffuf": ToolDef("ffuf", "ffuf", frozenset({"network"}), "Content discovery/fuzzing", manifest_flag="fuzz_enabled"),
    "nikto": ToolDef("nikto", "nikto", frozenset({"network"}), "Web server scanning", manifest_flag="nikto_enabled"),
    "retire": ToolDef("retire", "retire", frozenset({"disk"}), "JavaScript SCA"),
    "whatweb": ToolDef("whatweb", "whatweb", frozenset({"network"}), "Technology fingerprinting"),
    "s3scanner": ToolDef("s3scanner", "s3scanner", frozenset({"network"}), "Cloud bucket enumeration", manifest_flag="cloud_enum_enabled"),
    "linkfinder": ToolDef("linkfinder", "linkfinder", frozenset({"network"}), "JS endpoint extraction"),
    "testssl.sh": ToolDef("testssl.sh", "testssl.sh", frozenset({"network"}), "TLS/SSL configuration analysis", manifest_flag="tls_enabled"),
    "xsstrike": ToolDef("xsstrike", "xsstrike", frozenset({"network", "destructive"}), "Advanced XSS scanner", scan_mode="active"),
}


def get_binary_allowlist() -> set[str]:
    """Derive TOOL_BINARY_ALLOWLIST from TOOL_DEFS."""
    return {td.binary for td in TOOL_DEFS.values()}


def get_default_allow_tools() -> list[str]:
    """Derive default allow_tools list for ScopeManifest."""
    return [td.name for td in TOOL_DEFS.values() if td.default_allowed]


def get_registry() -> dict[str, "ToolSpec"]:
    """Derive REGISTRY from TOOL_DEFS (returns ToolSpec-compatible dicts)."""
    from BUGBOUNTY_AGENT.tools.registry import ToolSpec
    return {
        name: ToolSpec(name=td.name, capabilities=td.capabilities, description=td.description)
        for name, td in TOOL_DEFS.items()
    }
