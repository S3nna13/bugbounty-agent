"""Tests for EvidenceStore refactor (WS4 v5.3).

Covers:
1. Single connection reused across calls
2. add_finding idempotent (INSERT OR IGNORE)
3. update_finding persists changes
4. update_engagement_status works
5. Thread-safe concurrent add_finding calls
6. close() actually closes the connection
7. datetime.utcnow() replaced with timezone-aware UTC
"""

from __future__ import annotations

import sqlite3
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from unittest.mock import patch

import pytest

from BUGBOUNTY_AGENT.evidence.models import FindingRecord
from BUGBOUNTY_AGENT.evidence.store import EvidenceStore


@pytest.fixture()
def store(tmp_path):
    s = EvidenceStore(tmp_path / "data")
    yield s
    s.close()


# ------------------------------------------------------------------
# 1. Single long-lived connection (not reopened per operation)
# ------------------------------------------------------------------
class TestSingleConnection:
    def test_connection_is_reused(self, store: EvidenceStore):
        """The internal _conn attribute should be the same object across calls."""
        conn_before = store._conn
        # Perform an operation
        eng = store.create_engagement("test", "/scope")
        conn_after = store._conn
        assert conn_before is conn_after, "_conn must be the same object (no reconnect)"

    def test_no_connect_called_on_operations(self, store: EvidenceStore):
        """sqlite3.connect should NOT be called after __init__."""
        with patch("sqlite3.connect", side_effect=RuntimeError("should not reconnect")):
            eng = store.create_engagement("test2", "/scope")
            assert eng.id  # operation succeeded without new connect


# ------------------------------------------------------------------
# 2. add_finding idempotent (INSERT OR IGNORE)
# ------------------------------------------------------------------
class TestAddFindingIdempotent:
    def test_duplicate_finding_no_error(self, store: EvidenceStore):
        eng = store.create_engagement("test", "/scope")
        finding = FindingRecord(
            id="dup-id",
            engagement_id=eng.id,
            title="XSS",
            description="reflected XSS",
            cwe_ids=["CWE-79"],
            severity_guess="high",
            status="hypothesis",
            evidence_ids=[],
            raw={"url": "http://example.com"},
        )
        store.add_finding(finding)
        # Second insert with same ID must not raise
        store.add_finding(finding)
        findings = store.list_findings(eng.id)
        assert len(findings) == 1

    def test_duplicate_keeps_original(self, store: EvidenceStore):
        eng = store.create_engagement("test", "/scope")
        f1 = FindingRecord(
            id="dup-id",
            engagement_id=eng.id,
            title="Original",
            description="first",
        )
        f2 = FindingRecord(
            id="dup-id",
            engagement_id=eng.id,
            title="Changed",
            description="second",
        )
        store.add_finding(f1)
        store.add_finding(f2)  # ignored
        findings = store.list_findings(eng.id)
        assert findings[0].title == "Original"


# ------------------------------------------------------------------
# 3. update_finding persists changes
# ------------------------------------------------------------------
class TestUpdateFinding:
    def test_update_finding_persists(self, store: EvidenceStore):
        eng = store.create_engagement("test", "/scope")
        finding = FindingRecord(
            id="upd-1",
            engagement_id=eng.id,
            title="Initial Title",
            description="desc",
            severity_guess="low",
            status="hypothesis",
        )
        store.add_finding(finding)

        finding.title = "Updated Title"
        finding.severity_guess = "critical"
        finding.status = "confirmed"
        store.update_finding(finding)

        results = store.list_findings(eng.id)
        assert len(results) == 1
        assert results[0].title == "Updated Title"
        assert results[0].severity_guess == "critical"
        assert results[0].status == "confirmed"

    def test_update_finding_changes_all_mutable_fields(self, store: EvidenceStore):
        eng = store.create_engagement("test", "/scope")
        finding = FindingRecord(
            id="upd-2",
            engagement_id=eng.id,
            title="T",
            description="D",
            cwe_ids=["CWE-79"],
            evidence_ids=["e1"],
            raw={"k": "v"},
        )
        store.add_finding(finding)

        finding.description = "New D"
        finding.cwe_ids = ["CWE-79", "CWE-89"]
        finding.evidence_ids = ["e1", "e2"]
        finding.raw = {"k": "v", "extra": True}
        store.update_finding(finding)

        results = store.list_findings(eng.id)
        r = results[0]
        assert r.description == "New D"
        assert r.cwe_ids == ["CWE-79", "CWE-89"]
        assert r.evidence_ids == ["e1", "e2"]
        assert r.raw == {"k": "v", "extra": True}


# ------------------------------------------------------------------
# 4. update_engagement_status
# ------------------------------------------------------------------
class TestUpdateEngagementStatus:
    def test_update_engagement_status(self, store: EvidenceStore):
        eng = store.create_engagement("test", "/scope")
        assert eng.status == "running"

        store.update_engagement_status(eng.id, "completed")

        # Verify via raw SQL
        with store._lock:
            row = store._conn.execute(
                "SELECT status FROM engagements WHERE id=?", (eng.id,)
            ).fetchone()
        assert row["status"] == "completed"

    def test_update_engagement_status_nonexistent_is_noop(self, store: EvidenceStore):
        # Should not raise for a missing engagement
        store.update_engagement_status("nonexistent-id", "failed")


# ------------------------------------------------------------------
# 5. Thread-safe concurrent add_finding calls
# ------------------------------------------------------------------
class TestThreadSafety:
    def test_concurrent_add_finding(self, store: EvidenceStore):
        eng = store.create_engagement("conc", "/scope")
        errors: list[Exception] = []

        def add(i: int):
            try:
                f = FindingRecord(
                    id=f"thread-{i}",
                    engagement_id=eng.id,
                    title=f"Finding {i}",
                    description="concurrent test",
                )
                store.add_finding(f)
            except Exception as exc:
                errors.append(exc)

        with ThreadPoolExecutor(max_workers=8) as pool:
            futs = [pool.submit(add, i) for i in range(50)]
            for fut in as_completed(futs):
                fut.result()

        assert errors == [], f"Errors during concurrent writes: {errors}"
        findings = store.list_findings(eng.id)
        assert len(findings) == 50

    def test_concurrent_mixed_operations(self, store: EvidenceStore):
        eng = store.create_engagement("mix", "/scope")
        barrier = threading.Barrier(4)

        def writer(i: int):
            barrier.wait()
            f = FindingRecord(
                id=f"mix-{i}",
                engagement_id=eng.id,
                title=f"F {i}",
                description="d",
            )
            store.add_finding(f)

        def reader():
            barrier.wait()
            store.list_findings(eng.id)

        threads = []
        for i in range(3):
            threads.append(threading.Thread(target=writer, args=(i,)))
        threads.append(threading.Thread(target=reader))
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10)

        findings = store.list_findings(eng.id)
        assert len(findings) == 3


# ------------------------------------------------------------------
# 6. close() actually closes the connection
# ------------------------------------------------------------------
class TestClose:
    def test_close_makes_connection_unusable(self, store: EvidenceStore):
        store.close()
        with pytest.raises(Exception):
            store._conn.execute("SELECT 1")

    def test_close_idempotent(self, store: EvidenceStore):
        store.close()
        # Second close should not raise
        store.close()


# ------------------------------------------------------------------
# 7. datetime.utcnow replaced with timezone-aware UTC
# ------------------------------------------------------------------
class TestNoDeprecatedDatetime:
    def test_no_utcnow_in_source(self):
        """store.py must not contain datetime.utcnow()."""
        import inspect
        import BUGBOUNTY_AGENT.evidence.store as mod

        source = inspect.getsource(mod)
        assert "utcnow" not in source, "datetime.utcnow() is deprecated; use datetime.now(datetime.timezone.utc)"
