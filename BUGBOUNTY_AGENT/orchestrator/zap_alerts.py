"""Convert ZAP JSON API alert payloads into FindingRecord stubs."""

from __future__ import annotations

import json
import uuid
from pathlib import Path
from typing import Any

from BUGBOUNTY_AGENT.evidence.models import FindingRecord


def _risk_to_sev(risk: str | None) -> str:
    if not risk:
        return "medium"
    m = str(risk).lower()
    if m == "high":
        return "high"
    if m == "medium":
        return "medium"
    if m == "low":
        return "low"
    if m == "informational":
        return "info"
    return "medium"


def parse_zap_summary_json(path: Path, engagement_id: str) -> list[FindingRecord]:
    """Parse zap_passive_summary.json written by zap_scan.run_zap_passive_spider."""
    if not path.exists():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except json.JSONDecodeError:
        return []
    if not isinstance(data, dict) or not data.get("ok"):
        return []
    raw_alerts = data.get("alerts")
    items: list[Any] = []
    if isinstance(raw_alerts, list):
        items = raw_alerts
    elif isinstance(raw_alerts, dict):
        inner = raw_alerts.get("alerts")
        if isinstance(inner, list):
            items = inner
    out: list[FindingRecord] = []
    for a in items[:500]:
        if not isinstance(a, dict):
            continue
        name = str(a.get("name") or a.get("alert") or "ZAP alert")
        risk = a.get("risk") or a.get("Risk")
        desc = str(a.get("description") or a.get("desc") or "")[:8000]
        url = a.get("url") or ""
        fid = str(uuid.uuid4())
        out.append(
            FindingRecord(
                id=fid,
                engagement_id=engagement_id,
                title=name[:500],
                description=f"{desc}\nURL: {url}"[:8000],
                cwe_ids=[],
                severity_guess=_risk_to_sev(str(risk) if risk else None),
                status="hypothesis",
                evidence_ids=[],
                raw={
                    "source": "zap",
                    "unified": {
                        "interchange": "zap_json",
                        "tool": "zap",
                        "rule_id": str(a.get("id") or name)[:200],
                    },
                },
            )
        )
    return out
