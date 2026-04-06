"""LLM-assisted remediation guidance for security findings."""
from __future__ import annotations

import logging
import re
from typing import Any

logger = logging.getLogger(__name__)

# Control characters to strip (C0 controls except \n \r \t)
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

# Common prompt injection patterns to redact
_INJECTION_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"ignore\s+(all\s+)?previous\s+instructions?", re.IGNORECASE),
    re.compile(r"disregard\s+(all\s+)?previous\s+instructions?", re.IGNORECASE),
    re.compile(r"forget\s+(all\s+)?previous\s+instructions?", re.IGNORECASE),
    re.compile(r"^SYSTEM\s*:", re.IGNORECASE | re.MULTILINE),
    re.compile(r"^ASSISTANT\s*:", re.IGNORECASE | re.MULTILINE),
    re.compile(r"^USER\s*:", re.IGNORECASE | re.MULTILINE),
    re.compile(r"you\s+are\s+now\s+a\s+different", re.IGNORECASE),
    re.compile(r"reveal\s+(your\s+)?(system\s+)?secrets?", re.IGNORECASE),
]


def _sanitize_for_prompt(text: str) -> str:
    """Strip control characters and redact prompt injection patterns."""
    text = _CONTROL_CHAR_RE.sub("", text)
    for pattern in _INJECTION_PATTERNS:
        text = pattern.sub("[REDACTED]", text)
    return text

# Top 25 CWE fallback remediation map
CWE_REMEDIATION_MAP: dict[str, str] = {
    "CWE-79": (
        "Encode all user input before rendering in HTML. Use Content-Security-Policy "
        "headers. Implement input validation with allowlists."
    ),
    "CWE-89": (
        "Use parameterized queries or prepared statements. Never concatenate user "
        "input into SQL. Use an ORM where possible."
    ),
    "CWE-22": (
        "Validate and canonicalize file paths. Use allowlists for permitted "
        "directories. Never pass user input directly to file system operations."
    ),
    "CWE-78": (
        "Avoid shell commands with user input. Use subprocess with list args "
        "(not shell=True). Validate input against strict allowlists."
    ),
    "CWE-352": (
        "Implement anti-CSRF tokens on all state-changing forms. Use SameSite "
        "cookie attributes. Verify Origin/Referer headers."
    ),
    "CWE-918": (
        "Validate and allowlist destination URLs. Block requests to internal/private "
        "IP ranges. Use a server-side proxy with URL validation."
    ),
    "CWE-502": (
        "Never deserialize untrusted data. Use safe serialization formats (JSON). "
        "Implement integrity checks on serialized objects."
    ),
    "CWE-611": (
        "Disable external entity processing in XML parsers. Use defusedxml library. "
        "Validate XML input against schema."
    ),
    "CWE-287": (
        "Implement multi-factor authentication. Use proven auth libraries. Enforce "
        "strong password policies with rate limiting."
    ),
    "CWE-862": (
        "Implement authorization checks on every endpoint. Use role-based access "
        "control. Validate object-level permissions."
    ),
    "CWE-77": (
        "Avoid constructing commands from user input. Use parameterized APIs. "
        "Sanitize and validate all command arguments."
    ),
    "CWE-94": (
        "Never evaluate user-supplied code. Use sandboxing if code execution is "
        "required. Validate input against strict allowlists."
    ),
    "CWE-269": (
        "Apply the principle of least privilege. Regularly audit access controls. "
        "Implement proper role separation."
    ),
    "CWE-434": (
        "Validate file type, size, and content on upload. Store uploads outside "
        "the web root. Use randomized filenames."
    ),
    "CWE-476": (
        "Check for null/None before dereferencing. Use Optional types with "
        "proper guards. Enable strict null checks in the compiler/linter."
    ),
}


def generate_remediation(
    finding: Any,
    *,
    model_router: Any | None = None,
    model: str = "claude-sonnet-4-20250514",
) -> str:
    """Generate remediation guidance for a finding.

    Tries LLM-based generation first (if model_router is provided),
    then falls back to the static CWE remediation map.

    Args:
        finding: A FindingRecord instance.
        model_router: Optional LLM router with a .complete() method.
        model: Model ID for LLM-based generation.

    Returns:
        Remediation guidance string.
    """
    # Try LLM first
    if model_router is not None:
        try:
            safe_title = _sanitize_for_prompt(finding.title or "")
            safe_desc = _sanitize_for_prompt(finding.description or "")
            safe_cwes = ", ".join(finding.cwe_ids or [])
            safe_severity = _sanitize_for_prompt(finding.severity_guess or "unknown")
            prompt = (
                f"Provide specific, actionable remediation steps for this security vulnerability:\n"
                f"Title: {safe_title}\n"
                f"Description: {safe_desc}\n"
                f"CWE: {safe_cwes}\n"
                f"Severity: {safe_severity}\n\n"
                f"Give 3-5 concrete remediation steps."
            )
            return model_router.complete(prompt, system="You are a security remediation expert.")
        except Exception as exc:
            logger.warning("llm_remediation_failed: %s", exc)

    # Fallback to static CWE map
    for cwe_id in (finding.cwe_ids or []):
        normalized = cwe_id.upper().strip()
        if not normalized.startswith("CWE-"):
            normalized = f"CWE-{normalized}"
        if normalized in CWE_REMEDIATION_MAP:
            return CWE_REMEDIATION_MAP[normalized]

    return (
        "Review the finding details and apply appropriate security controls "
        "based on the vulnerability type."
    )


def enrich_findings_with_remediation(findings: list, **kwargs: Any) -> list:
    """Add remediation guidance to each finding's raw dict.

    Args:
        findings: List of FindingRecord instances.
        **kwargs: Passed through to generate_remediation (e.g., model_router).

    Returns:
        A new list of FindingRecord instances with remediation in raw dict.
        Original findings are not mutated.
    """
    from BUGBOUNTY_AGENT.evidence.models import FindingRecord

    enriched: list = []
    for f in findings:
        guidance = generate_remediation(f, **kwargs)
        new_raw = dict(f.raw) if f.raw else {}
        new_raw["remediation"] = guidance
        try:
            enriched.append(
                FindingRecord(
                    id=f.id,
                    engagement_id=f.engagement_id,
                    title=f.title,
                    description=f.description,
                    cwe_ids=f.cwe_ids,
                    severity_guess=f.severity_guess,
                    status=f.status,
                    evidence_ids=f.evidence_ids,
                    raw=new_raw,
                )
            )
        except Exception:
            # Fallback for non-Pydantic objects (e.g., MagicMock in tests)
            f.raw = new_raw
            enriched.append(f)
    return enriched
