"""Generate Markdown report from findings."""

from __future__ import annotations

from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape

from BUGBOUNTY_AGENT.evidence.models import FindingRecord
from BUGBOUNTY_AGENT.reporting.cvss import approximate_base_score_from_severity, severity_to_cvss_vector


def render_report(
    engagement_name: str,
    findings: list[FindingRecord],
    out_path: Path,
) -> str:
    tmpl_dir = Path(__file__).resolve().parent / "templates"
    env = Environment(
        loader=FileSystemLoader(str(tmpl_dir)),
        autoescape=select_autoescape(enabled_extensions=()),
    )
    tmpl = env.get_template("report.md.j2")
    rows = []
    for f in findings:
        sev = (f.severity_guess or "medium").lower()
        rows.append(
            {
                "title": f.title,
                "description": f.description,
                "cwe_ids": f.cwe_ids,
                "severity": sev,
                "cvss_vector": severity_to_cvss_vector(sev),
                "cvss_score": approximate_base_score_from_severity(sev),
                "evidence_ids": f.evidence_ids,
                "status": f.status,
            }
        )
    md = tmpl.render(engagement_name=engagement_name, findings=rows)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(md, encoding="utf-8")
    return md
