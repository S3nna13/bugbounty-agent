"""Schemathesis API fuzzer for OpenAPI and GraphQL schemas."""

from __future__ import annotations

import json
import logging
import uuid
from pathlib import Path

import yaml

from BUGBOUNTY_AGENT.evidence.models import FindingRecord
from BUGBOUNTY_AGENT.tools.runner import RunResult, run_tool, which_or_raise
from BUGBOUNTY_AGENT.tools.validators import validate_url

logger = logging.getLogger(__name__)

# Mapping of HTTP status codes to likely CWE categories
_STATUS_CWE_MAP: dict[int, tuple[str, str]] = {
    500: ("CWE-755", "Improper handling of exceptional conditions"),
    401: ("CWE-287", "Improper authentication"),
    403: ("CWE-862", "Missing authorization"),
    400: ("CWE-20", "Improper input validation"),
}


def run_schemathesis(
    schema_url: str,
    work_dir: Path,
    *,
    max_examples: int = 50,
    base_url: str | None = None,
    timeout: int = 600,
) -> RunResult:
    """Run schemathesis against an API schema.

    The schema can be an OpenAPI or GraphQL endpoint URL.  Results are
    recorded as a VCR cassette YAML file at ``schemathesis_cassette.yaml``
    inside *work_dir*.
    """
    validate_url(schema_url)
    if base_url is not None:
        validate_url(base_url)

    exe = which_or_raise("schemathesis")
    cassette_path = work_dir / "schemathesis_cassette.yaml"
    stderr_path = work_dir / "schemathesis.err"

    argv = [
        exe,
        "run",
        schema_url,
        "--cassette-path", str(cassette_path),
        "--hypothesis-max-examples", str(max_examples),
    ]
    if base_url is not None:
        argv.extend(["--base-url", base_url])

    return run_tool(
        argv,
        cwd=work_dir,
        timeout_sec=float(timeout),
        stdout_path=work_dir / "schemathesis.stdout",
        stderr_path=stderr_path,
    )


def parse_schemathesis_cassette(
    cassette_path: Path,
    engagement_id: str,
) -> list[FindingRecord]:
    """Parse a VCR cassette YAML file into :class:`FindingRecord` instances.

    Each interaction that resulted in a 4xx/5xx response is converted to
    a finding.  Duplicate status/URI pairs are deduplicated.
    """
    if not cassette_path.exists():
        logger.debug("Cassette file not found: %s", cassette_path)
        return []

    try:
        data = yaml.safe_load(cassette_path.read_text(errors="replace"))
    except Exception:
        logger.warning("Failed to parse cassette YAML: %s", cassette_path, exc_info=True)
        return []

    if not isinstance(data, dict):
        return []

    interactions = data.get("interactions") or data.get("http_interactions") or []
    if not isinstance(interactions, list):
        return []

    findings: list[FindingRecord] = []
    seen: set[tuple[int, str]] = set()

    for interaction in interactions:
        try:
            response = interaction.get("response", {})
            request = interaction.get("request", {})
            status_code = int(response.get("status", {}).get("code", 200))
            uri = request.get("uri", "unknown")
            method = request.get("method", "GET")
        except (AttributeError, TypeError, ValueError):
            continue

        if status_code < 400:
            continue

        key = (status_code, uri)
        if key in seen:
            continue
        seen.add(key)

        cwe_id, cwe_desc = _STATUS_CWE_MAP.get(status_code, ("", ""))
        cwe_ids = [cwe_id] if cwe_id else []

        severity = "high" if status_code >= 500 else "medium"

        findings.append(
            FindingRecord(
                id=f"schemathesis-{uuid.uuid4().hex[:12]}",
                engagement_id=engagement_id,
                title=f"API {method} {uri} returned {status_code}",
                description=(
                    f"Schemathesis fuzzing triggered HTTP {status_code} on "
                    f"{method} {uri}. {cwe_desc}."
                ),
                cwe_ids=cwe_ids,
                severity_guess=severity,
                status="hypothesis",
                raw={"interaction": interaction},
            )
        )

    return findings
