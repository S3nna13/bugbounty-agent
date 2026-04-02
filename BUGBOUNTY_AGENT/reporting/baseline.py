"""Compare findings between engagements for regression tracking."""

from __future__ import annotations

import hashlib
import logging
from dataclasses import dataclass, field
from typing import Any

logger = logging.getLogger(__name__)


@dataclass
class BaselineDiff:
    """Result of comparing two engagement finding sets."""

    new_findings: list = field(default_factory=list)
    resolved_findings: list = field(default_factory=list)
    persisting_findings: list = field(default_factory=list)

    @property
    def summary(self) -> dict:
        return {
            "new": len(self.new_findings),
            "resolved": len(self.resolved_findings),
            "persisting": len(self.persisting_findings),
        }


def _finding_signature(finding: Any) -> str:
    """Generate a stable signature for matching findings across engagements."""
    title = (getattr(finding, "title", "") or "").strip().lower()
    cwes = ",".join(sorted(getattr(finding, "cwe_ids", []) or []))
    severity = (getattr(finding, "severity_guess", "") or "").strip().lower()
    raw = getattr(finding, "raw", {}) or {}
    url = raw.get("url", "")
    key = f"{title}:{cwes}:{severity}:{url}"
    return hashlib.sha256(key.encode()).hexdigest()[:16]


def compare_engagements(
    store: Any,
    base_engagement_id: str,
    current_engagement_id: str,
) -> BaselineDiff:
    """Compare findings between a baseline and current engagement."""
    base_findings = store.list_findings(base_engagement_id)
    current_findings = store.list_findings(current_engagement_id)

    base_sigs = {_finding_signature(f): f for f in base_findings}
    current_sigs = {_finding_signature(f): f for f in current_findings}

    diff = BaselineDiff()

    for sig, finding in current_sigs.items():
        if sig in base_sigs:
            diff.persisting_findings.append(finding)
        else:
            diff.new_findings.append(finding)

    for sig, finding in base_sigs.items():
        if sig not in current_sigs:
            diff.resolved_findings.append(finding)

    logger.info(
        "baseline_comparison base=%s current=%s new=%d resolved=%d persisting=%d",
        base_engagement_id[:8],
        current_engagement_id[:8],
        len(diff.new_findings),
        len(diff.resolved_findings),
        len(diff.persisting_findings),
    )
    return diff


def render_baseline_report(diff: BaselineDiff) -> str:
    """Render a Markdown report from a baseline comparison."""
    lines = ["# Baseline Comparison Report\n"]
    lines.append("## Summary")
    lines.append(f"- **New findings**: {len(diff.new_findings)}")
    lines.append(f"- **Resolved findings**: {len(diff.resolved_findings)}")
    lines.append(f"- **Persisting findings**: {len(diff.persisting_findings)}")
    lines.append("")

    if diff.new_findings:
        lines.append("## New Findings (Regressions)")
        for f in diff.new_findings:
            lines.append(f"- [{f.severity_guess}] {f.title}")
        lines.append("")

    if diff.resolved_findings:
        lines.append("## Resolved Findings")
        for f in diff.resolved_findings:
            lines.append(f"- ~~[{f.severity_guess}] {f.title}~~")
        lines.append("")

    return "\n".join(lines)
