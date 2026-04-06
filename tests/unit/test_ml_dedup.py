"""Tests for finding deduplication."""

from __future__ import annotations

import uuid

import pytest

from BUGBOUNTY_AGENT.evidence.models import FindingRecord
from BUGBOUNTY_AGENT.ml.dedup import deduplicate_findings, _exact_dedup


def _f(title: str, desc: str = "description", cwe: list[str] | None = None) -> FindingRecord:
    return FindingRecord(
        id=str(uuid.uuid4()),
        engagement_id="eng-1",
        title=title,
        description=desc,
        cwe_ids=cwe or [],
        severity_guess="medium",
        status="hypothesis",
        evidence_ids=[],
        raw={},
    )


def test_empty_list() -> None:
    assert deduplicate_findings([]) == []


def test_single_item() -> None:
    f = _f("XSS finding")
    result = deduplicate_findings([f])
    assert len(result) == 1


def test_exact_duplicate_removed() -> None:
    f1 = _f("SQL Injection", "desc of sql injection")
    f2 = _f("SQL Injection", "desc of sql injection")  # identical title+desc
    result = _exact_dedup([f1, f2])
    assert len(result) == 1


def test_different_descriptions_kept() -> None:
    f1 = _f("XSS", "XSS in search field")
    f2 = _f("XSS", "XSS in comment field")  # different description
    result = _exact_dedup([f1, f2])
    assert len(result) == 2


def test_three_identical_reduced_to_one() -> None:
    findings = [_f("SSRF", "server side request forgery") for _ in range(3)]
    result = _exact_dedup(findings)
    assert len(result) == 1


def test_deduplicate_preserves_unique_findings() -> None:
    findings = [
        _f("XSS", "cross-site scripting"),
        _f("SQLi", "sql injection"),
        _f("SSRF", "server-side request forgery"),
    ]
    result = deduplicate_findings(findings)
    assert len(result) == 3


def test_deduplicate_removes_exact_dups() -> None:
    findings = [
        _f("XSS", "cross-site scripting"),
        _f("XSS", "cross-site scripting"),  # exact dup
        _f("SQLi", "sql injection"),
    ]
    result = deduplicate_findings(findings)
    assert len(result) == 2
    titles = {f.title for f in result}
    assert titles == {"XSS", "SQLi"}


def test_deduplicate_does_not_mutate_input() -> None:
    findings = [_f("XSS", "xss desc"), _f("SQLi", "sqli desc")]
    original_len = len(findings)
    deduplicate_findings(findings)
    assert len(findings) == original_len  # input list unchanged
