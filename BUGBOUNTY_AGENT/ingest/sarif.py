"""Parse SARIF 2.1.x into FindingRecord (unified interchange)."""

from __future__ import annotations

import json
import logging
import re
import uuid
from pathlib import Path
from typing import Any

from BUGBOUNTY_AGENT.evidence.models import FindingRecord

logger = logging.getLogger(__name__)


def _first_msg_text(result: dict[str, Any]) -> str:
    m = result.get("message") or {}
    if isinstance(m, dict) and m.get("text"):
        return str(m["text"])
    return ""


def _location_snippet(loc: dict[str, Any]) -> tuple[str | None, int | None]:
    pl = loc.get("physicalLocation") or {}
    art = pl.get("artifactLocation") or {}
    uri = art.get("uri")
    reg = pl.get("region") or {}
    line = reg.get("startLine")
    return (uri if isinstance(uri, str) else None, int(line) if line is not None else None)


def _extract_cwes(result: dict[str, Any], rules_index: dict[str, dict[str, Any]]) -> list[str]:
    out: list[str] = []
    props = result.get("properties")
    if isinstance(props, dict):
        for k in ("cwe", "cwes", "CWE"):
            v = props.get(k)
            if isinstance(v, list):
                for x in v:
                    s = str(x).strip()
                    if s:
                        out.append(s if s.startswith("CWE-") else f"CWE-{s}")
            elif isinstance(v, str) and v.strip():
                out.append(v if v.startswith("CWE-") else f"CWE-{v}")
    rid = result.get("ruleId")
    if isinstance(rid, str) and rid in rules_index:
        rprops = (rules_index[rid].get("properties") or {}) if isinstance(
            rules_index[rid], dict
        ) else {}
        if isinstance(rprops, dict):
            for k in ("cwe", "tags"):
                v = rprops.get(k)
                if isinstance(v, list):
                    for x in v:
                        if isinstance(x, str) and re.match(r"^CWE-\d+", x):
                            out.append(x)
                elif isinstance(v, str) and re.match(r"^CWE-\d+", v):
                    out.append(v)
    seen: set[str] = set()
    uniq: list[str] = []
    for c in out:
        if c not in seen:
            seen.add(c)
            uniq.append(c)
    return uniq


def _severity_from_level(level: str | None) -> str | None:
    if not level:
        return None
    m = str(level).lower()
    if m in ("error",):
        return "high"
    if m in ("warning",):
        return "medium"
    if m in ("note", "none"):
        return "low"
    return m


def _cvss_from_result(result: dict[str, Any]) -> str | None:
    props = result.get("properties")
    if not isinstance(props, dict):
        return None
    for key in ("cvssv3_vector", "cvssVector", "cvss"):
        v = props.get(key)
        if isinstance(v, str) and v.strip():
            return v.strip()
    return None


def parse_sarif_file(path: Path) -> dict[str, Any]:
    """Load SARIF JSON; raise if invalid."""
    raw = path.read_text(encoding="utf-8", errors="replace")
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise ValueError("SARIF root must be an object")
    return data


def sarif_to_finding_records(
    data: dict[str, Any],
    engagement_id: str,
    *,
    source_tool: str,
) -> list[FindingRecord]:
    """Convert SARIF document to FindingRecord list."""
    # Check SARIF version
    sarif_version = data.get("version")
    if sarif_version != "2.1.0":
        raise ValueError(f"Unsupported SARIF version: {sarif_version}")

    runs = data.get("runs")
    if not isinstance(runs, list):
        return []
    out: list[FindingRecord] = []
    for run in runs:
        if not isinstance(run, dict):
            continue
        tool = run.get("tool") or {}
        driver = tool.get("driver") if isinstance(tool, dict) else {}
        driver_name = ""
        if isinstance(driver, dict):
            driver_name = str(driver.get("name") or "")
        rules_raw = driver.get("rules") if isinstance(driver, dict) else []
        rules_index: dict[str, dict[str, Any]] = {}
        if isinstance(rules_raw, list):
            for rule in rules_raw:
                if isinstance(rule, dict) and rule.get("id"):
                    rules_index[str(rule["id"])] = rule

        results = run.get("results")
        if not isinstance(results, list):
            continue
        for res in results:
            if not isinstance(res, dict):
                continue
            rule_id = res.get("ruleId")
            rid = str(rule_id) if rule_id is not None else "unknown"
            title = rid
            if rid in rules_index:
                rinfo = rules_index[rid].get("shortDescription") or rules_index[rid].get(
                    "fullDescription"
                )
                if isinstance(rinfo, dict) and rinfo.get("text"):
                    title = str(rinfo["text"])[:500]
            msg = _first_msg_text(res) or title
            locs = res.get("locations") or []
            uri: str | None = None
            line: int | None = None
            if isinstance(locs, list) and locs:
                u, ln = _location_snippet(locs[0] if isinstance(locs[0], dict) else {})
                uri, line = u, ln

                # Warn if locations were truncated
                max_locations = 5
                if len(locs) > max_locations:
                    dropped = len(locs) - max_locations
                    logger.warning(
                        "Result '%s' has %d locations; truncating to %d (dropping %d)",
                        rid, len(locs), max_locations, dropped,
                    )

            cwes = _extract_cwes(res, rules_index)
            level = res.get("level")
            if isinstance(level, str):
                sev = _severity_from_level(level)
            else:
                sev = "medium"
            cvss = _cvss_from_result(res)
            desc_parts = [msg]
            if uri:
                desc_parts.append(f"Location: {uri}" + (f":{line}" if line else ""))
            fid = str(uuid.uuid4())
            raw_blob: dict[str, Any] = {
                "source": "sarif",
                "driver": driver_name or source_tool,
                "rule_id": rid,
                "sarif_level": level,
                "locations": locs[:5] if isinstance(locs, list) else [],
            }
            out.append(
                FindingRecord(
                    id=fid,
                    engagement_id=engagement_id,
                    title=title[:500],
                    description="\n".join(desc_parts)[:8000],
                    cwe_ids=cwes,
                    severity_guess=sev,
                    status="hypothesis",
                    evidence_ids=[],
                    raw={
                        **raw_blob,
                        "unified": {
                            "interchange": "sarif",
                            "tool": source_tool,
                            "rule_id": rid,
                            "cvss_base_vector": cvss,
                        },
                    },
                )
            )
    return out


def sarif_results_to_findings(
    sarif_path: Path,
    engagement_id: str,
    source_tool: str,
) -> list[FindingRecord]:
    """Parse SARIF file path into findings."""
    if not sarif_path.exists():
        return []
    data = parse_sarif_file(sarif_path)
    return sarif_to_finding_records(data, engagement_id, source_tool=source_tool)
