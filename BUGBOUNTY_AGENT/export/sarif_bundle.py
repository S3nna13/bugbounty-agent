"""Export findings as a SARIF 2.1.0 bundle for third-party import."""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)


def _build_rules(findings: list) -> list[dict[str, Any]]:
    """Build SARIF rules array from findings, deduplicating by rule ID."""
    seen: set[str] = set()
    rules: list[dict[str, Any]] = []
    for f in findings:
        rule_id = getattr(f, "id", None) or str(id(f))
        # Use the raw rule_id if available from SARIF ingest
        raw = getattr(f, "raw", None)
        if isinstance(raw, dict):
            rule_id = raw.get("rule_id", rule_id)
        if rule_id in seen:
            continue
        seen.add(rule_id)
        title = getattr(f, "title", "Unknown Finding")
        description = getattr(f, "description", "")
        cwe_ids = getattr(f, "cwe_ids", [])
        rule: dict[str, Any] = {
            "id": rule_id,
            "shortDescription": {"text": title[:500]},
            "fullDescription": {"text": description[:2000]},
        }
        if cwe_ids:
            rule["properties"] = {"tags": cwe_ids}
        rules.append(rule)
    return rules


def _finding_to_sarif_result(finding: Any) -> dict[str, Any]:
    """Convert a single finding to a SARIF result object."""
    raw = getattr(finding, "raw", None) or {}
    rule_id = raw.get("rule_id", getattr(finding, "id", "unknown"))
    title = getattr(finding, "title", "Unknown Finding")
    description = getattr(finding, "description", "")
    severity = getattr(finding, "severity_guess", "medium") or "medium"

    # Map severity to SARIF level
    level_map = {
        "critical": "error",
        "high": "error",
        "medium": "warning",
        "low": "note",
        "info": "note",
        "informational": "note",
    }
    level = level_map.get(severity.lower(), "warning")

    result: dict[str, Any] = {
        "ruleId": rule_id,
        "level": level,
        "message": {"text": description[:2000] or title},
    }

    # Add locations from raw data if available
    locations_raw = raw.get("locations", [])
    if isinstance(locations_raw, list) and locations_raw:
        result["locations"] = locations_raw

    # Add CWE properties
    cwe_ids = getattr(finding, "cwe_ids", [])
    if cwe_ids:
        result["properties"] = {"cwe": cwe_ids}

    return result


def export_sarif_bundle(findings: list, output_path: Path) -> Path:
    """Export findings as a SARIF 2.1.0 bundle file."""
    sarif: dict[str, Any] = {
        "version": "2.1.0",
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "bugbounty-agent",
                        "version": "5.0.0",
                        "rules": _build_rules(findings),
                    }
                },
                "results": [_finding_to_sarif_result(f) for f in findings],
            }
        ],
    }
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(sarif, indent=2), encoding="utf-8")
    logger.info("Exported SARIF bundle with %d findings to %s", len(findings), output_path)
    return output_path
