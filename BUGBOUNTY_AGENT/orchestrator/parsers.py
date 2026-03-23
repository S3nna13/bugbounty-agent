"""Parse tool outputs into FindingRecord stubs."""

from __future__ import annotations

import json
import uuid
from pathlib import Path

from BUGBOUNTY_AGENT.evidence.models import FindingRecord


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
                raw={"source": "nuclei", "template_id": obj.get("template-id")},
            )
        )
    return out
