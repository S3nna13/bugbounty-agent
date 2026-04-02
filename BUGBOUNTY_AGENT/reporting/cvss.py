"""CVSS v3.1 helper — draft vectors from severity."""

from __future__ import annotations

import logging
from typing import Any

logger = logging.getLogger(__name__)

try:
    import cvss as _cvss_lib

    def score_from_vector(vector: str) -> float:
        """Compute CVSS v3.1 base score from a vector string using the cvss library."""
        return float(_cvss_lib.CVSS3(vector).base_score)
except ImportError:
    def score_from_vector(vector: str) -> float:  # type: ignore[misc]
        """Fallback: return 0.0 and log warning when cvss library is not installed."""
        logger.warning("cvss library not installed, cannot compute score from vector: %s", vector)
        return 0.0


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
    """Compute the CVSS base score from the severity's draft vector.

    Uses the cvss library for accurate computation when available,
    otherwise falls back to the library fallback (0.0 + warning).
    """
    vector = severity_to_cvss_vector(severity.lower())
    computed = score_from_vector(vector)
    if computed > 0.0:
        return computed
    # Fallback approximate scores if library is unavailable
    _FALLBACK_SCORES = {
        "critical": 9.8,
        "high": 7.1,
        "medium": 4.2,
        "low": 2.4,
        "info": 0.0,
    }
    return _FALLBACK_SCORES.get(severity.lower(), 4.0)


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
