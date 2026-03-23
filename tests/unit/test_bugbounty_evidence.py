"""Evidence store tests."""

from pathlib import Path

from BUGBOUNTY_AGENT.evidence.store import EvidenceStore


def test_evidence_store_roundtrip(tmp_path: Path):
    s = EvidenceStore(tmp_path)
    e = s.create_engagement("e1", "scope.yaml")
    f = s.list_findings(e.id)
    assert f == []
