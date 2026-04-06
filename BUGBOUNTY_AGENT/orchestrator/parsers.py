"""Parse tool outputs into FindingRecord stubs."""

from __future__ import annotations

import json
import uuid
from pathlib import Path

from BUGBOUNTY_AGENT.evidence.models import FindingRecord

# Known dangling CNAME providers (subdomain takeover targets)
_DANGLING_PROVIDERS = {
    "amazonaws.com", "azurewebsites.net", "cloudapp.net", "herokuapp.com",
    "fastly.net", "ghost.io", "shopify.com", "statuspage.io", "zendesk.com",
    "github.io", "readthedocs.io", "surge.sh", "tumblr.com", "wordpress.com",
}


def parse_dnsx_jsonl(path: Path, engagement_id: str) -> list[FindingRecord]:
    """Parse dnsx JSON lines output into FindingRecords.

    Flags CNAME records pointing to known dangling providers as potential
    subdomain takeover candidates (HIGH severity, CWE-284).
    """
    if not path.exists():
        return []
    out: list[FindingRecord] = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue

        host = obj.get("host", "")
        cnames = obj.get("cname", [])
        if isinstance(cnames, str):
            cnames = [cnames]

        for cname in cnames:
            cname_lower = cname.lower().rstrip(".")
            for provider in _DANGLING_PROVIDERS:
                if cname_lower == provider or cname_lower.endswith("." + provider):
                    fid = str(uuid.uuid4())
                    out.append(
                        FindingRecord(
                            id=fid,
                            engagement_id=engagement_id,
                            title=f"Potential Subdomain Takeover: {host}",
                            description=(
                                f"{host} has a CNAME pointing to {cname} ({provider}). "
                                f"If the target resource is unclaimed, this may be vulnerable "
                                f"to subdomain takeover."
                            ),
                            cwe_ids=["CWE-284"],
                            severity_guess="high",
                            status="hypothesis",
                            evidence_ids=[],
                            raw={
                                "source": "dnsx",
                                "host": host,
                                "cname": cname,
                                "provider": provider,
                                "raw_record": obj,
                            },
                        )
                    )

    return out


def parse_naabu_jsonl(path: Path, engagement_id: str) -> list[FindingRecord]:
    """Parse naabu port scan JSON lines into FindingRecords.

    Open ports on standard web ports are informational.
    Unusual/high-risk ports are flagged as low severity.
    """
    if not path.exists():
        return []

    _COMMON_PORTS = {80, 443, 8080, 8443, 8000, 8888}
    _HIGH_RISK_PORTS = {21, 22, 23, 25, 3306, 5432, 6379, 27017, 9200, 5601}

    out: list[FindingRecord] = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue

        host = obj.get("host", "")
        port = obj.get("port", 0)
        protocol = obj.get("protocol", "tcp")

        if not host or not port:
            continue

        try:
            port_int = int(port)
        except (ValueError, TypeError):
            continue

        if port_int in _HIGH_RISK_PORTS:
            severity = "low"
            title = f"Exposed sensitive service port {port}/{protocol} on {host}"
            cwe_ids = ["CWE-16"]
        elif port_int not in _COMMON_PORTS:
            severity = "info"
            title = f"Open port {port}/{protocol} on {host}"
            cwe_ids = []
        else:
            continue  # skip common web ports — not interesting findings

        fid = str(uuid.uuid4())
        out.append(
            FindingRecord(
                id=fid,
                engagement_id=engagement_id,
                title=title,
                description=f"Port {port}/{protocol} found open on {host} during port scan.",
                cwe_ids=cwe_ids,
                severity_guess=severity,
                status="hypothesis",
                evidence_ids=[],
                raw={"source": "naabu", "host": host, "port": port, "protocol": protocol},
            )
        )

    return out


def parse_corsy_json(path: Path, engagement_id: str) -> list[FindingRecord]:
    """Parse Corsy JSON output into FindingRecords."""
    if not path.exists():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (json.JSONDecodeError, OSError):
        return []
    findings: list[FindingRecord] = []
    if isinstance(data, dict):
        for url, issues in data.items():
            if not isinstance(issues, list):
                continue
            for issue in issues:
                findings.append(FindingRecord(
                    id=str(uuid.uuid4()),
                    engagement_id=engagement_id,
                    title=f"CORS Misconfiguration: {issue.get('type', 'unknown')}",
                    description=f"URL: {url}\nClass: {issue.get('class', '')}\nCredentials: {issue.get('credentials', '')}",
                    cwe_ids=["CWE-942"],
                    severity_guess="medium",
                    status="new",
                    evidence_ids=[],
                    raw={"url": url, "tool": "corsy", **issue},
                ))
    return findings


def parse_ffuf_json(path: Path, engagement_id: str) -> list[FindingRecord]:
    """Parse ffuf JSON output into FindingRecords."""
    if not path.exists():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (json.JSONDecodeError, OSError):
        return []
    findings: list[FindingRecord] = []
    results = data.get("results", [])
    for r in results:
        status = r.get("status", 0)
        url = r.get("url", r.get("input", {}).get("FUZZ", ""))
        if status in (200, 201, 301, 302, 403):
            findings.append(FindingRecord(
                id=str(uuid.uuid4()),
                engagement_id=engagement_id,
                title=f"Discovered path: {url} (HTTP {status})",
                description=f"Content length: {r.get('length', 'unknown')}, Words: {r.get('words', 'unknown')}",
                cwe_ids=["CWE-538"] if status == 200 else [],
                severity_guess="info",
                status="new",
                evidence_ids=[],
                raw={"url": url, "status": status, "tool": "ffuf", **r},
            ))
    return findings


def parse_crlfuzz_txt(path: Path, engagement_id: str) -> list[FindingRecord]:
    """Parse CRLFuzz text output into FindingRecords."""
    if not path.exists():
        return []
    findings: list[FindingRecord] = []
    try:
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            url = line.strip()
            if url and url.startswith("http"):
                findings.append(FindingRecord(
                    id=str(uuid.uuid4()),
                    engagement_id=engagement_id,
                    title=f"CRLF Injection: {url}",
                    description=f"CRLFuzz confirmed CRLF injection at {url}",
                    cwe_ids=["CWE-93"],
                    severity_guess="medium",
                    status="new",
                    evidence_ids=[],
                    raw={"url": url, "tool": "crlfuzz"},
                ))
    except OSError:
        pass
    return findings


def parse_testssl_json(path: Path, engagement_id: str) -> list[FindingRecord]:
    """Parse testssl.sh JSON output into FindingRecords."""
    if not path.exists():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (json.JSONDecodeError, OSError):
        return []
    findings: list[FindingRecord] = []
    entries = data if isinstance(data, list) else data.get("scanResult", [{}])[0].get("vulnerabilities", [])
    for entry in entries:
        severity = entry.get("severity", "INFO").lower()
        if severity in ("ok", "info"):
            continue
        finding_id = entry.get("id", "unknown")
        findings.append(FindingRecord(
            id=str(uuid.uuid4()),
            engagement_id=engagement_id,
            title=f"TLS Issue: {finding_id}",
            description=entry.get("finding", ""),
            cwe_ids=["CWE-326"] if "weak" in finding_id.lower() else ["CWE-295"],
            severity_guess=severity if severity in ("low", "medium", "high", "critical") else "low",
            status="new",
            evidence_ids=[],
            raw={"tool": "testssl", **entry},
        ))
    return findings


def parse_nikto_json(path: Path, engagement_id: str) -> list[FindingRecord]:
    """Parse Nikto JSON output into FindingRecords."""
    if not path.exists():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (json.JSONDecodeError, OSError):
        return []
    findings: list[FindingRecord] = []
    vulns: list[dict] = []
    if isinstance(data, list):
        for host_data in data:
            if isinstance(host_data, dict):
                vulns.extend(host_data.get("vulnerabilities", []))
    elif isinstance(data, dict):
        vulns = data.get("vulnerabilities", [])
    for v in vulns:
        osvdb = v.get("OSVDB", v.get("id", ""))
        findings.append(FindingRecord(
            id=str(uuid.uuid4()),
            engagement_id=engagement_id,
            title=f"Nikto: {v.get('msg', 'Web server issue')}",
            description=v.get("msg", ""),
            cwe_ids=[],
            severity_guess="info",
            status="new",
            evidence_ids=[],
            raw={"tool": "nikto", "osvdb": osvdb, **v},
        ))
    return findings


def parse_commix_stdout(path: Path, engagement_id: str) -> list[FindingRecord]:
    """Parse Commix stdout for confirmed injection indicators."""
    if not path.exists():
        return []
    findings: list[FindingRecord] = []
    try:
        content = path.read_text(encoding="utf-8", errors="replace")
        if "is injectable" in content.lower() or "command injection" in content.lower():
            findings.append(FindingRecord(
                id=str(uuid.uuid4()),
                engagement_id=engagement_id,
                title="Command Injection (Commix)",
                description=content[:500],
                cwe_ids=["CWE-78"],
                severity_guess="critical",
                status="new",
                evidence_ids=[],
                raw={"tool": "commix", "output_preview": content[:1000]},
            ))
    except OSError:
        pass
    return findings


def parse_nuclei_jsonl(path: Path, engagement_id: str) -> list[FindingRecord]:
    if not path.exists():
        return []
    out: list[FindingRecord] = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        info = obj.get("info") or {}
        sev = (info.get("severity") or "info").lower()
        name = info.get("name") or obj.get("template-id") or "Nuclei finding"
        tid = str(uuid.uuid4())
        tid_template = obj.get("template-id")
        out.append(
            FindingRecord(
                id=tid,
                engagement_id=engagement_id,
                title=name,
                description=json.dumps(obj, indent=2)[:8000],
                cwe_ids=[],
                severity_guess=sev,
                status="hypothesis",
                evidence_ids=[],
                raw={
                    "source": "nuclei",
                    "template_id": tid_template,
                    "unified": {
                        "interchange": "nuclei_jsonl",
                        "tool": "nuclei",
                        "rule_id": str(tid_template or ""),
                    },
                },
            )
        )
    return out
