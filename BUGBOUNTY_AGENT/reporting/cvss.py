"""CVSS v3.1 helper — draft vectors from severity."""

from __future__ import annotations

from typing import Any


SEVERITY_TO_SCORE = {
    "critical": 9.0,
    "high": 7.5,
    "medium": 5.5,
    "low": 3.5,
    "info": 0.0,
}


def severity_to_cvss_vector(severity: str) -> str:
    """Return a minimal CVSS:3.1 vector string for documentation (draft)."""
    s = severity.lower()
    if s == "critical":
        return "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    if s == "high":
        return "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:L"
    if s == "medium":
        return "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N"
    if s == "low":
        return "CVSS:3.1/AV:N/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N"
    return "CVSS:3.1/AV:N/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N"


def approximate_base_score_from_severity(severity: str) -> float:
    return float(SEVERITY_TO_SCORE.get(severity.lower(), 4.0))


def parse_cvss_vector(vector: str) -> dict[str, Any]:
    """Extract metrics from CVSS:3.1/AV:... string (minimal)."""
    out: dict[str, Any] = {"raw": vector}
    if not vector.startswith("CVSS:3.1"):
        return out
    for part in vector.split("/")[1:]:
        if ":" in part:
            k, v = part.split(":", 1)
            out[k] = v
    return out
