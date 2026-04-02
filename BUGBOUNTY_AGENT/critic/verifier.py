"""Critic / verifier — multi-check verification before reporting."""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from typing import Any

from BUGBOUNTY_AGENT.evidence.models import FindingRecord

logger = logging.getLogger(__name__)

_VALID_SEVERITIES = {"info", "low", "medium", "high", "critical"}

# Patterns commonly used to inject fake LLM responses into prompts
_INJECTION_PATTERNS = [
    re.compile(r"Confidence\s*\(\s*\d+\s*-\s*\d+\s*\)\s*:\s*\d+", re.IGNORECASE),
    re.compile(r"^\s*\d{1,3}\s*$", re.MULTILINE),  # bare confidence number on its own line
]


def _sanitize_for_critic(text: str) -> str:
    """Sanitize user-controlled text before interpolating into LLM prompts.

    - Strips ASCII control characters (0x00-0x1F, 0x7F) including newlines.
    - Redacts common prompt-injection patterns that could fake model output.
    """
    # Strip all C0 control characters (0x00-0x1F) and DEL (0x7F)
    cleaned = re.sub(r"[\x00-\x1f\x7f]", " ", text)
    # Collapse multiple spaces introduced by control-char removal
    cleaned = re.sub(r"  +", " ", cleaned).strip()
    # Redact injection patterns
    for pattern in _INJECTION_PATTERNS:
        cleaned = pattern.sub("[REDACTED]", cleaned)
    return cleaned


_GENERIC_TITLE_BLOCKLIST = {
    "finding", "vulnerability", "issue", "bug", "problem",
    "test", "todo", "fixme", "untitled", "n/a", "none",
}

# CVSS thresholds per severity for cross-consistency checks
_SEVERITY_CVSS_MINIMUMS: dict[str, float] = {
    "critical": 9.0,
    "high": 7.0,
    "medium": 4.0,
    "low": 0.1,
    "info": 0.0,
}


@dataclass
class VerificationResult:
    """Structured result from finding verification."""
    passed: bool
    confidence: float  # 0.0 - 1.0
    reason: str


def verify_finding(
    f: FindingRecord,
    model_router: Any | None = None,
) -> VerificationResult:
    """Return a VerificationResult after running multiple checks.

    Checks performed:
    1. Non-empty title
    2. Description minimum length
    3. Severity is valid
    4. Title is not a generic placeholder
    5. CVSS cross-consistency (if CVSS score present)
    6. LLM second-pass verification (if model_router available)
    """
    # Check 1: non-empty title
    if not f.title.strip():
        return VerificationResult(passed=False, confidence=1.0, reason="empty_title")

    # Check 2: description minimum length
    if len(f.description.strip()) < 10:
        return VerificationResult(
            passed=False, confidence=1.0, reason="description_too_short"
        )

    # Check 3: severity must be valid (if provided)
    severity = (f.severity_guess or "").strip().lower()
    if severity and severity not in _VALID_SEVERITIES:
        return VerificationResult(
            passed=False,
            confidence=1.0,
            reason=f"invalid_severity: '{f.severity_guess}' not in {_VALID_SEVERITIES}",
        )

    # Check 4: title must not be a generic placeholder
    title_lower = f.title.strip().lower()
    if title_lower in _GENERIC_TITLE_BLOCKLIST:
        return VerificationResult(
            passed=False,
            confidence=0.9,
            reason=f"generic_title: '{f.title}' is a known placeholder",
        )

    # Check 5: CVSS cross-consistency
    cvss_score = f.raw.get("cvss_score") or f.raw.get("cvss")
    if cvss_score is not None and severity:
        try:
            cvss_val = float(cvss_score)
            if severity == "critical" and cvss_val < 7.0:
                return VerificationResult(
                    passed=False,
                    confidence=0.85,
                    reason=(
                        f"cvss_severity_mismatch: severity='{severity}' "
                        f"but cvss={cvss_val:.1f} < 7.0"
                    ),
                )
            if severity == "high" and cvss_val < 4.0:
                return VerificationResult(
                    passed=False,
                    confidence=0.8,
                    reason=(
                        f"cvss_severity_mismatch: severity='{severity}' "
                        f"but cvss={cvss_val:.1f} < 4.0"
                    ),
                )
        except (ValueError, TypeError):
            pass  # Non-numeric CVSS — skip check

    # Check 6: LLM second-pass verification (optional)
    llm_confidence: float | None = None
    if model_router is not None:
        try:
            llm_prompt = (
                "You are a security finding verifier. Evaluate if the following "
                "is a real, actionable security finding. Respond with ONLY a number "
                "from 0 to 100 representing your confidence that this is a real "
                "security vulnerability.\n\n"
                f"Title: {_sanitize_for_critic(f.title)}\n"
                f"Description: {_sanitize_for_critic(f.description[:1000])}\n\n"
                "Confidence (0-100):"
            )
            response = model_router.complete(llm_prompt, system="You are a security expert.")
            # Parse confidence from response — extract first number found
            match = re.search(r"\b(\d{1,3})\b", response.strip())
            if match:
                llm_confidence = float(match.group(1))
                if llm_confidence < 30:
                    return VerificationResult(
                        passed=False,
                        confidence=llm_confidence / 100.0,
                        reason=f"llm_low_confidence: model rated {llm_confidence}/100",
                    )
        except Exception as exc:
            logger.warning("LLM verification failed, skipping: %s", exc)

    # All checks passed
    final_confidence = (llm_confidence / 100.0) if llm_confidence is not None else 0.7
    return VerificationResult(passed=True, confidence=final_confidence, reason="ok")


def verify_all(
    findings: list[FindingRecord],
    model_router: Any | None = None,
) -> list[tuple[str, bool, str]]:
    """Verify all findings and return (id, passed, reason) tuples."""
    results: list[tuple[str, bool, str]] = []
    for f in findings:
        vr = verify_finding(f, model_router=model_router)
        results.append((f.id, vr.passed, vr.reason))
    return results
