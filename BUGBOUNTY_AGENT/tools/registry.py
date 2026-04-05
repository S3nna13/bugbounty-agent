"""Tool registry — names, capability tags, and JSON-schema-shaped summaries."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class ToolSpec:
    name: str
    capabilities: frozenset[str]  # network, disk, destructive
    description: str


REGISTRY: dict[str, ToolSpec] = {
    "subfinder": ToolSpec(
        "subfinder",
        frozenset({"network"}),
        "Passive subdomain enumeration",
    ),
    "httpx": ToolSpec(
        "httpx",
        frozenset({"network"}),
        "HTTP probing and tech detection",
    ),
    "katana": ToolSpec(
        "katana",
        frozenset({"network"}),
        "Web crawling",
    ),
    "nuclei": ToolSpec(
        "nuclei",
        frozenset({"network", "destructive"}),
        "Template-based vulnerability scanning",
    ),
    "semgrep": ToolSpec(
        "semgrep",
        frozenset({"disk"}),
        "Static analysis (SAST)",
    ),
    "trivy": ToolSpec(
        "trivy",
        frozenset({"disk"}),
        "SCA / misconfiguration scanning",
    ),
    "gitleaks": ToolSpec(
        "gitleaks",
        frozenset({"disk"}),
        "Secret scanning (SARIF)",
    ),
    "zap": ToolSpec(
        "zap",
        frozenset({"network"}),
        "OWASP ZAP passive spider/alerts (REST; set ZAP_PROXY)",
    ),
    "dnsx": ToolSpec(
        "dnsx",
        frozenset({"network"}),
        "DNS resolution and record enumeration",
    ),
    "naabu": ToolSpec(
        "naabu",
        frozenset({"network"}),
        "Port scanning (SYN/CONNECT)",
    ),
    "arjun": ToolSpec(
        "arjun",
        frozenset({"network"}),
        "HTTP parameter discovery",
    ),
    "gowitness": ToolSpec(
        "gowitness",
        frozenset({"network", "disk"}),
        "Web screenshot capture",
    ),
    "trufflehog": ToolSpec(
        "trufflehog",
        frozenset({"disk"}),
        "Secret and credential scanning",
    ),
    "sqlmap": ToolSpec(
        "sqlmap",
        frozenset({"network", "destructive"}),
        "SQL injection detection and exploitation",
    ),
    "dalfox": ToolSpec(
        "dalfox",
        frozenset({"network", "destructive"}),
        "XSS vulnerability scanner",
    ),
    "gau": ToolSpec(
        "gau",
        frozenset({"network"}),
        "Fetch known URLs from AlienVault OTX, Wayback Machine, and Common Crawl",
    ),
    "graphql-cop": ToolSpec(
        "graphql-cop",
        frozenset({"network"}),
        "GraphQL security auditing",
    ),
    "pyshark": ToolSpec(
        "pyshark",
        frozenset({"network"}),
        "Packet capture and analysis (tshark wrapper)",
    ),
    "nmap": ToolSpec(
        "nmap",
        frozenset({"network", "destructive"}),
        "Network scanning and service enumeration",
    ),
    "interactsh-client": ToolSpec(
        "interactsh-client",
        frozenset({"network"}),
        "OOB interaction server for blind vulnerability detection",
    ),
    "feroxbuster": ToolSpec(
        "feroxbuster",
        frozenset({"network"}),
        "Directory and content brute-forcing",
    ),
    "schemathesis": ToolSpec(
        "schemathesis",
        frozenset({"network", "destructive"}),
        "API fuzzing for OpenAPI and GraphQL schemas",
    ),
    "vulnhuntr": ToolSpec(
        "vulnhuntr",
        frozenset({"disk"}),
        "LLM-powered zero-shot vulnerability discovery",
    ),
    "uncover": ToolSpec(
        "uncover",
        frozenset({"network"}),
        "Asset discovery via Shodan, Censys, and Fofa",
    ),
    "commix": ToolSpec(
        "commix",
        frozenset({"network", "destructive"}),
        "Command injection detection and exploitation",
    ),
    "tplmap": ToolSpec(
        "tplmap",
        frozenset({"network", "destructive"}),
        "Server-side template injection scanner",
    ),
    "crlfuzz": ToolSpec(
        "crlfuzz",
        frozenset({"network"}),
        "CRLF injection scanner",
    ),
    "corsy": ToolSpec(
        "corsy",
        frozenset({"network"}),
        "CORS misconfiguration scanner",
    ),
    "jwt_tool": ToolSpec(
        "jwt_tool",
        frozenset({"network"}),
        "JWT security testing",
    ),
    "smuggler": ToolSpec(
        "smuggler",
        frozenset({"network", "destructive"}),
        "HTTP request smuggling detector",
    ),
    "ssrfmap": ToolSpec(
        "ssrfmap",
        frozenset({"network", "destructive"}),
        "SSRF detection and exploitation",
    ),
    "ffuf": ToolSpec(
        "ffuf",
        frozenset({"network"}),
        "Web content discovery and fuzzing",
    ),
    "nikto": ToolSpec(
        "nikto",
        frozenset({"network"}),
        "Web server vulnerability scanner",
    ),
    "linkfinder": ToolSpec(
        "linkfinder",
        frozenset({"network"}),
        "JavaScript endpoint and URL extraction",
    ),
    "testssl.sh": ToolSpec(
        "testssl.sh",
        frozenset({"network"}),
        "TLS/SSL configuration analysis",
    ),
    "xsstrike": ToolSpec(
        "xsstrike",
        frozenset({"network", "destructive"}),
        "Advanced XSS scanner with DOM-based and WAF bypass",
    ),
    "retire": ToolSpec(
        "retire",
        frozenset({"disk"}),
        "JavaScript SCA — detect vulnerable JS libraries",
    ),
    "whatweb": ToolSpec(
        "whatweb",
        frozenset({"network"}),
        "Technology fingerprinting",
    ),
    "s3scanner": ToolSpec(
        "s3scanner",
        frozenset({"network"}),
        "S3 bucket misconfiguration scanner",
    ),
}


def tool_summary() -> dict[str, Any]:
    return {
        name: {
            "capabilities": sorted(spec.capabilities),
            "description": spec.description,
        }
        for name, spec in REGISTRY.items()
    }
