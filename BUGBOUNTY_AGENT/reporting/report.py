"""Generate Markdown report from findings."""

from __future__ import annotations

import html as _html
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, select_autoescape

from BUGBOUNTY_AGENT.evidence.models import FindingRecord
from BUGBOUNTY_AGENT.reporting.cvss import (
    approximate_base_score_from_severity,
    severity_to_cvss_vector,
)


def generate_narrative_section(
    findings: list[FindingRecord],
    engagement_name: str,
    client: Any,  # anthropic.Anthropic
    model: str = "claude-sonnet-4-20250514",
) -> str:
    """Generate a 2-3 paragraph executive summary using Claude.

    Designed for CISO-level readers — focuses on business risk and remediation
    priorities, not technical details. Called only when use_llm_narrative=True
    is passed to render_report().

    Args:
        findings: List of FindingRecord instances from the engagement.
        engagement_name: Name of the engagement for context.
        client: Initialized anthropic.Anthropic client.
        model: Claude model ID to use.

    Returns:
        Markdown-formatted executive summary string.
    """
    if not findings:
        return "*No vulnerabilities were found during this engagement.*"

    # Build compact finding summary for LLM context
    sev_counts: dict[str, int] = {}
    cwe_set: set[str] = set()
    for f in findings:
        sev = f.severity_guess or "unknown"
        sev_counts[sev] = sev_counts.get(sev, 0) + 1
        cwe_set.update(f.cwe_ids)

    sev_summary = ", ".join(f"{v} {k}" for k, v in sorted(sev_counts.items()))
    cwe_summary = ", ".join(sorted(cwe_set)[:10])

    finding_titles = "\n".join(
        f"- [{f.severity_guess or 'unknown'}] {f.title}" for f in findings[:20]
    )

    prompt = (
        f"Write a 2-3 paragraph executive summary for a security assessment report.\n\n"
        f"Engagement: {engagement_name}\n"
        f"Finding count by severity: {sev_summary}\n"
        f"Top CWEs identified: {cwe_summary or 'none'}\n\n"
        f"Key findings:\n{finding_titles}\n\n"
        f"Write for a CISO audience. Focus on business risk and remediation priorities. "
        f"Do not use jargon without explanation. Format as Markdown paragraphs."
    )

    try:
        response = client.messages.create(
            model=model,
            max_tokens=512,
            messages=[{"role": "user", "content": prompt}],
        )
        return response.content[0].text if response.content else ""
    except Exception as exc:
        return f"*Executive summary generation failed: {exc}*"


def render_report(
    engagement_name: str,
    findings: list[FindingRecord],
    out_path: Path,
    *,
    use_llm_narrative: bool = False,
    anthropic_client: Any | None = None,
    llm_model: str = "claude-opus-4-6",
) -> str:
    """Render a Markdown security report from findings.

    Args:
        engagement_name: Label for the report header.
        findings: FindingRecord list to include.
        out_path: Output path for the .md file.
        use_llm_narrative: If True, prepend an LLM-generated executive summary.
        anthropic_client: anthropic.Anthropic instance (required if use_llm_narrative).
        llm_model: Claude model ID for narrative generation.

    Returns:
        Rendered Markdown string (also written to out_path).

    Note: Existing call sites that pass no kwargs continue to work unchanged —
    use_llm_narrative defaults to False, so no API calls are made.
    """
    tmpl_dir = Path(__file__).resolve().parent / "templates"
    env = Environment(
        loader=FileSystemLoader(str(tmpl_dir)),
        autoescape=select_autoescape(["html", "xml", "md"]),
    )
    tmpl = env.get_template("report.md.j2")
    rows = []
    for f in findings:
        sev = (f.severity_guess or "medium").lower()
        rows.append(
            {
                "title": _html.escape(f.title),
                "description": _html.escape(f.description),
                "cwe_ids": f.cwe_ids,
                "severity": sev,
                "cvss_vector": severity_to_cvss_vector(sev),
                "cvss_score": approximate_base_score_from_severity(sev),
                "evidence_ids": f.evidence_ids,
                "status": _html.escape(f.status),
            }
        )

    md = tmpl.render(engagement_name=engagement_name, findings=rows)

    # Optionally prepend LLM executive summary
    if use_llm_narrative and anthropic_client is not None:
        narrative = generate_narrative_section(
            findings, engagement_name, anthropic_client, llm_model
        )
        md = f"## Executive Summary\n\n{narrative}\n\n---\n\n{md}"

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(md, encoding="utf-8")
    return md
