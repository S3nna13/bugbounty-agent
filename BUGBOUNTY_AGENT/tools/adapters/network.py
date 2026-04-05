"""Passive network traffic analysis using pyshark (tshark wrapper).

This adapter analyzes existing PCAP files only — it NEVER captures live
traffic. Bug bounty researchers may provide PCAP files captured during
authorized testing sessions for post-hoc analysis.

Requires: pyshark + tshark (brew install wireshark on macOS, or apt install tshark)
Install: pip install 'bugbounty-agent[network]'
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from BUGBOUNTY_AGENT.evidence.models import FindingRecord


def analyze_pcap(
    pcap_path: Path,
    out_dir: Path,
    *,
    target_hosts: list[str] | None = None,
    timeout_sec: float = 300.0,
) -> dict[str, Any]:
    """Analyze a PCAP file and return a structured summary.

    Args:
        pcap_path: Path to the .pcap or .pcapng file.
        out_dir: Directory to write analysis output.
        target_hosts: If provided, only include traffic to/from these hosts.
        timeout_sec: Analysis timeout.

    Returns:
        {
            "http_requests": [{"method", "uri", "host", "response_code"}, ...],
            "dns_queries": [{"query", "response"}, ...],
            "tls_snis": [str, ...],
            "suspicious_patterns": [{"description", "detail"}, ...],
            "total_packets": int,
        }

    Caller is responsible for scope-checking target_hosts against the
    PolicyEngine before calling this function.
    """
    try:
        import pyshark
    except ImportError:
        return {
            "error": "pyshark not installed. Run: pip install 'bugbounty-agent[network]'",
            "http_requests": [],
            "dns_queries": [],
            "tls_snis": [],
            "suspicious_patterns": [],
            "total_packets": 0,
        }

    if not pcap_path.exists():
        return {
            "error": f"PCAP file not found: {pcap_path}",
            "http_requests": [],
            "dns_queries": [],
            "tls_snis": [],
            "suspicious_patterns": [],
            "total_packets": 0,
        }

    http_requests: list[dict[str, str]] = []
    dns_queries: list[dict[str, str]] = []
    tls_snis: set[str] = set()
    suspicious: list[dict[str, str]] = []
    total = 0

    # Suspicious patterns in HTTP traffic
    _SQLI = re.compile(r"(union\s+select|sleep\(|' or '1'='1|--\s*$)", re.IGNORECASE)
    _XSS = re.compile(r"(<script|javascript:|on\w+=)", re.IGNORECASE)
    _TRAVERSAL = re.compile(r"(\.\./|\.\.\\|%2e%2e)", re.IGNORECASE)

    try:
        cap = pyshark.FileCapture(
            str(pcap_path),
            display_filter="http or dns or tls",
            keep_packets=False,
        )
        for pkt in cap:
            total += 1
            if total > 5000:  # Safety limit — large PCAPs can exhaust memory
                break

            try:
                # HTTP layer
                if hasattr(pkt, "http"):
                    method = getattr(pkt.http, "request_method", "")
                    uri = getattr(pkt.http, "request_uri", "")
                    host = getattr(pkt.http, "host", "")
                    code = getattr(pkt.http, "response_code", "")

                    # Scope filter
                    if target_hosts and not any(h in host for h in target_hosts):
                        continue

                    if method:
                        entry = {"method": method, "uri": uri[:500], "host": host, "response_code": code}
                        http_requests.append(entry)

                        # Check for suspicious payloads
                        full_uri = f"{host}{uri}"
                        if _SQLI.search(full_uri):
                            suspicious.append({
                                "description": "Potential SQL injection payload",
                                "detail": full_uri[:200],
                            })
                        if _XSS.search(full_uri):
                            suspicious.append({
                                "description": "Potential XSS payload",
                                "detail": full_uri[:200],
                            })
                        if _TRAVERSAL.search(full_uri):
                            suspicious.append({
                                "description": "Potential path traversal",
                                "detail": full_uri[:200],
                            })

                # DNS layer
                elif hasattr(pkt, "dns"):
                    qname = getattr(pkt.dns, "qry_name", "")
                    resp = getattr(pkt.dns, "resp_name", "")
                    if qname:
                        dns_queries.append({"query": qname, "response": resp})

                # TLS SNI
                elif hasattr(pkt, "tls"):
                    sni = getattr(pkt.tls, "handshake_extensions_server_name", "")
                    if sni:
                        tls_snis.add(sni)

            except AttributeError:
                continue

        cap.close()

    except Exception as exc:
        return {
            "error": str(exc),
            "http_requests": http_requests,
            "dns_queries": dns_queries,
            "tls_snis": list(tls_snis),
            "suspicious_patterns": suspicious,
            "total_packets": total,
        }

    # Write summary JSON
    import json
    summary = {
        "http_requests": http_requests[:500],
        "dns_queries": dns_queries[:500],
        "tls_snis": list(tls_snis),
        "suspicious_patterns": suspicious,
        "total_packets": total,
    }
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "pcap_analysis.json").write_text(
        json.dumps(summary, indent=2), encoding="utf-8"
    )
    return summary


def pcap_to_findings(
    analysis: dict[str, Any],
    engagement_id: str,
) -> list[FindingRecord]:
    """Convert PCAP analysis summary into FindingRecord instances."""
    import uuid

    findings: list[FindingRecord] = []

    for pattern in analysis.get("suspicious_patterns", []):
        fid = str(uuid.uuid4())
        desc = pattern.get("description", "Suspicious network pattern")
        detail = pattern.get("detail", "")
        severity = "medium"
        cwe_ids: list[str] = []

        if "SQL injection" in desc:
            severity = "high"
            cwe_ids = ["CWE-89"]
        elif "XSS" in desc:
            severity = "medium"
            cwe_ids = ["CWE-79"]
        elif "path traversal" in desc:
            severity = "high"
            cwe_ids = ["CWE-22"]

        findings.append(
            FindingRecord(
                id=fid,
                engagement_id=engagement_id,
                title=desc,
                description=f"Detected in PCAP traffic: {detail}",
                cwe_ids=cwe_ids,
                severity_guess=severity,
                status="hypothesis",
                evidence_ids=[],
                raw={"source": "pcap_analysis", "detail": detail[:500]},
            )
        )

    return findings
