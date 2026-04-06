"""Ensure the repository root is importable when pytest does not apply [tool.pytest] pythonpath."""

from __future__ import annotations

import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

import pytest


@pytest.fixture
def mock_evidence_store(tmp_path):
    from BUGBOUNTY_AGENT.evidence.store import EvidenceStore
    return EvidenceStore(tmp_path / "test_evidence")


@pytest.fixture
def sample_scope_manifest():
    from BUGBOUNTY_AGENT.policy.schema import ScopeManifest
    return ScopeManifest(
        name="test-engagement",
        domains=["example.com", "*.example.com"],
        hosts=["10.0.0.1"],
        cidrs=["192.168.1.0/24"],
        out_of_scope_patterns=["admin\\.example\\.com"],
        allow_tools=["subfinder", "httpx", "nuclei", "dnsx", "nmap"],
        scan_mode="passive_safe",
    )


@pytest.fixture
def mock_policy_engine(sample_scope_manifest):
    from BUGBOUNTY_AGENT.policy.engine import PolicyEngine
    return PolicyEngine(sample_scope_manifest)


@pytest.fixture
def mock_audit_log(tmp_path):
    from BUGBOUNTY_AGENT.policy.audit import AuditLog
    return AuditLog(tmp_path / "audit.jsonl")


@pytest.fixture
def sample_finding_record():
    from BUGBOUNTY_AGENT.evidence.models import FindingRecord
    def _factory(**overrides):
        defaults = dict(
            id="finding-001",
            engagement_id="eng-001",
            title="XSS in login form",
            description="Reflected XSS via the username parameter on /login endpoint",
            cwe_ids=["CWE-79"],
            severity_guess="high",
            status="draft",
            evidence_ids=[],
            raw={"url": "https://example.com/login", "parameter": "username"},
        )
        defaults.update(overrides)
        return FindingRecord(**defaults)
    return _factory
