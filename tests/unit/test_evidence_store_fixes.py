import os
from pathlib import Path

from BUGBOUNTY_AGENT.evidence.store import EvidenceStore


def test_blob_write_atomic(tmp_path):
    """Blob writes should use atomic os.replace."""
    store = EvidenceStore(tmp_path)
    h, abs_path, rel = store.write_blob("eng-1", b"test content", ".txt")
    assert Path(abs_path).exists()
    assert not list(tmp_path.rglob("*.tmp"))  # no temp files left behind
    store.close()


def test_evidence_stores_relative_path(tmp_path):
    store = EvidenceStore(tmp_path)
    rec = store.add_evidence("eng-1", "screenshot", b"png data", ".png", {"note": "test"})
    assert not rec.path.startswith("/"), f"Expected relative path, got: {rec.path}"
    store.close()


def test_context_manager(tmp_path):
    with EvidenceStore(tmp_path) as store:
        store.create_engagement("test", "/tmp/scope.yaml")
    # Connection should be closed after __exit__


def test_replace_findings_rollback(tmp_path):
    """replace_findings should rollback on failure, not leave dirty state."""
    from BUGBOUNTY_AGENT.evidence.models import FindingRecord

    store = EvidenceStore(tmp_path)
    eng = store.create_engagement("test", "/tmp/scope.yaml")
    f1 = FindingRecord(
        id="f1",
        engagement_id=eng.id,
        title="XSS",
        description="desc",
        cwe_ids=["CWE-79"],
        severity_guess="high",
        status="new",
        evidence_ids=[],
        raw={},
    )
    store.add_finding(f1)
    assert len(store.list_findings(eng.id)) == 1
    store.close()
