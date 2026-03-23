"""Critic / verifier — lightweight checks before reporting."""

from __future__ import annotations

from BUGBOUNTY_AGENT.evidence.models import FindingRecord


def verify_finding(f: FindingRecord) -> tuple[bool, str]:
    """Return (ok, reason). MVP: require non-empty title and description."""
    if not f.title.strip():
        return False, "empty_title"
    if len(f.description.strip()) < 10:
        return False, "description_too_short"
    return True, "ok"


def verify_all(findings: list[FindingRecord]) -> list[tuple[str, bool, str]]:
    return [(f.id, *verify_finding(f)) for f in findings]
