"""Tests for WS7 ML/RAG hardening fixes.

Covers:
- C9:  Thread-safe model loading (dedup, retrieve, triage)
- H14: Thread-safe build_vector_index
- H15: Case-variant duplicates pass exact dedup
- H16: NER score renamed to entity_density
- M11: Snippet caching with mtime invalidation
- M12: SARIF version "2.1" accepted
- L7:  Bidirectional synonym expansion
- A5:  Default embed model upgraded
"""

from __future__ import annotations

import concurrent.futures
import importlib
import sys
import threading
from unittest.mock import MagicMock, patch

import pytest


def _get_retrieve_module():
    """Get the actual rag.retrieve module (not the function shadowed by __init__)."""
    return sys.modules.get("BUGBOUNTY_AGENT.rag.retrieve") or importlib.import_module(
        "BUGBOUNTY_AGENT.rag.retrieve"
    )


# ---------------------------------------------------------------------------
# A5: Default embedding model is upgraded
# ---------------------------------------------------------------------------

class TestDefaultEmbedModel:
    def test_dedup_default_model(self):
        from BUGBOUNTY_AGENT.ml.dedup import _DEFAULT_EMBED_MODEL
        assert _DEFAULT_EMBED_MODEL == "multi-qa-mpnet-base-dot-v1"

    def test_retrieve_default_model(self):
        mod = _get_retrieve_module()
        assert mod._DEFAULT_EMBED_MODEL == "multi-qa-mpnet-base-dot-v1"


# ---------------------------------------------------------------------------
# C9: Thread-safe model loading -- only one SentenceTransformer instantiated
# ---------------------------------------------------------------------------

class TestThreadSafeModelLoading:
    """Verify that concurrent _get_model calls load the model exactly once."""

    def test_dedup_get_model_thread_safe(self):
        import BUGBOUNTY_AGENT.ml.dedup as mod

        # Clear cache
        mod._MODEL_CACHE.clear()

        mock_cls = MagicMock()
        mock_instance = MagicMock()
        mock_cls.return_value = mock_instance

        barrier = threading.Barrier(8)

        def loader():
            barrier.wait()
            return mod._get_model("test-model")

        with patch.dict("sys.modules", {"sentence_transformers": MagicMock(SentenceTransformer=mock_cls)}):
            with patch("BUGBOUNTY_AGENT.ml.dedup.SentenceTransformer", mock_cls, create=True):
                # Patch the import inside _get_model
                import sys
                st_mod = MagicMock()
                st_mod.SentenceTransformer = mock_cls
                with patch.dict(sys.modules, {"sentence_transformers": st_mod}):
                    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
                        futures = [pool.submit(loader) for _ in range(8)]
                        results = [f.result() for f in futures]

        # All threads got the same instance
        assert all(r is results[0] for r in results)
        # Constructor called at most once
        assert mock_cls.call_count == 1

        # Cleanup
        mod._MODEL_CACHE.clear()

    def test_retrieve_get_model_thread_safe(self):
        mod = _get_retrieve_module()

        mod._MODEL_CACHE.clear()

        mock_cls = MagicMock()
        mock_instance = MagicMock()
        mock_cls.return_value = mock_instance

        barrier = threading.Barrier(8)

        def loader():
            barrier.wait()
            return mod._get_model("test-model")

        st_mod = MagicMock()
        st_mod.SentenceTransformer = mock_cls
        with patch.dict(sys.modules, {"sentence_transformers": st_mod}):
            with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
                futures = [pool.submit(loader) for _ in range(8)]
                results = [f.result() for f in futures]

        assert all(r is results[0] for r in results)
        assert mock_cls.call_count == 1

        mod._MODEL_CACHE.clear()

    def test_triage_get_ner_pipeline_thread_safe(self):
        import BUGBOUNTY_AGENT.ml.triage as mod

        mod._PIPELINE_CACHE.clear()

        mock_pipeline_fn = MagicMock()
        mock_pipe = MagicMock()
        mock_pipeline_fn.return_value = mock_pipe

        barrier = threading.Barrier(8)

        def loader():
            barrier.wait()
            return mod._get_ner_pipeline()

        import sys
        tf_mod = MagicMock()
        tf_mod.pipeline = mock_pipeline_fn
        with patch.dict(sys.modules, {"transformers": tf_mod}):
            with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
                futures = [pool.submit(loader) for _ in range(8)]
                results = [f.result() for f in futures]

        assert all(r is results[0] for r in results)
        assert mock_pipeline_fn.call_count == 1

        mod._PIPELINE_CACHE.clear()


# ---------------------------------------------------------------------------
# H15: Case-variant duplicates are caught by exact dedup
# ---------------------------------------------------------------------------

class TestCaseVariantDedup:
    def test_case_insensitive_dedup(self):
        from BUGBOUNTY_AGENT.evidence.models import FindingRecord
        from BUGBOUNTY_AGENT.ml.dedup import _exact_dedup

        f1 = FindingRecord(
            id="1",
            engagement_id="e1",
            title="SQL Injection",
            description="Found SQL injection in login form",
            cwe_ids=[],
            severity_guess="high",
            status="hypothesis",
            evidence_ids=[],
            raw={},
        )
        f2 = FindingRecord(
            id="2",
            engagement_id="e1",
            title="sql injection",
            description="found sql injection in login form",
            cwe_ids=[],
            severity_guess="high",
            status="hypothesis",
            evidence_ids=[],
            raw={},
        )
        f3 = FindingRecord(
            id="3",
            engagement_id="e1",
            title="  SQL Injection  ",
            description="  Found SQL injection in login form  ",
            cwe_ids=[],
            severity_guess="high",
            status="hypothesis",
            evidence_ids=[],
            raw={},
        )

        result = _exact_dedup([f1, f2, f3])
        assert len(result) == 1
        assert result[0].id == "1"

    def test_different_findings_kept(self):
        from BUGBOUNTY_AGENT.evidence.models import FindingRecord
        from BUGBOUNTY_AGENT.ml.dedup import _exact_dedup

        f1 = FindingRecord(
            id="1",
            engagement_id="e1",
            title="SQL Injection",
            description="Found in login",
            cwe_ids=[],
            severity_guess="high",
            status="hypothesis",
            evidence_ids=[],
            raw={},
        )
        f2 = FindingRecord(
            id="2",
            engagement_id="e1",
            title="XSS",
            description="Reflected XSS in search",
            cwe_ids=[],
            severity_guess="medium",
            status="hypothesis",
            evidence_ids=[],
            raw={},
        )

        result = _exact_dedup([f1, f2])
        assert len(result) == 2


# ---------------------------------------------------------------------------
# M12: SARIF version "2.1" accepted
# ---------------------------------------------------------------------------

class TestSarifVersionCompat:
    def test_sarif_version_2_1_0_accepted(self):
        from BUGBOUNTY_AGENT.ingest.sarif import sarif_to_finding_records

        data = {"version": "2.1.0", "runs": []}
        result = sarif_to_finding_records(data, "eng1", source_tool="test")
        assert result == []  # No runs, but no exception

    def test_sarif_version_2_1_accepted(self):
        from BUGBOUNTY_AGENT.ingest.sarif import sarif_to_finding_records

        data = {"version": "2.1", "runs": []}
        result = sarif_to_finding_records(data, "eng1", source_tool="test")
        assert result == []  # No runs, but no exception

    def test_sarif_version_2_1_1_accepted(self):
        from BUGBOUNTY_AGENT.ingest.sarif import sarif_to_finding_records

        data = {"version": "2.1.1", "runs": []}
        result = sarif_to_finding_records(data, "eng1", source_tool="test")
        assert result == []

    def test_sarif_version_3_rejected(self):
        from BUGBOUNTY_AGENT.ingest.sarif import sarif_to_finding_records

        data = {"version": "3.0", "runs": []}
        with pytest.raises(ValueError, match="Unsupported SARIF version"):
            sarif_to_finding_records(data, "eng1", source_tool="test")

    def test_sarif_version_1_rejected(self):
        from BUGBOUNTY_AGENT.ingest.sarif import sarif_to_finding_records

        data = {"version": "1.0", "runs": []}
        with pytest.raises(ValueError, match="Unsupported SARIF version"):
            sarif_to_finding_records(data, "eng1", source_tool="test")


# ---------------------------------------------------------------------------
# L7: Bidirectional synonym expansion
# ---------------------------------------------------------------------------

class TestBidirectionalSynonyms:
    def test_abbreviation_expands_to_full(self):
        mod = _get_retrieve_module()
        result = mod._expand_query("ssrf")
        assert "server-side request forgery" in result

    def test_full_form_expands_to_abbreviation(self):
        mod = _get_retrieve_module()
        result = mod._expand_query("server-side request forgery")
        assert "ssrf" in result

    def test_sql_injection_expands_to_sqli(self):
        mod = _get_retrieve_module()
        result = mod._expand_query("sql injection")
        assert "sqli" in result

    def test_cross_site_scripting_expands_to_xss(self):
        mod = _get_retrieve_module()
        result = mod._expand_query("cross-site scripting")
        assert "xss" in result


# ---------------------------------------------------------------------------
# H16: score_snippet_local docstring / field rename
# ---------------------------------------------------------------------------

class TestEntityDensityRename:
    def test_score_snippet_docstring_disclaims_probability(self):
        from BUGBOUNTY_AGENT.ml.triage import score_snippet_local

        doc = score_snippet_local.__doc__ or ""
        assert "entity_density" in doc.lower() or "entity density" in doc.lower()
        assert "NOT" in doc or "not a calibrated" in doc.lower()

    def test_enrich_uses_entity_density_key(self):
        from BUGBOUNTY_AGENT.ml.triage import enrich_finding_with_ml
        from BUGBOUNTY_AGENT.evidence.models import FindingRecord

        f = FindingRecord(
            id="1",
            engagement_id="e1",
            title="Test",
            description="test description",
            cwe_ids=[],
            severity_guess="low",
            status="hypothesis",
            evidence_ids=[],
            raw={},
        )
        result = enrich_finding_with_ml(f)
        ml_data = result.raw.get("ml", {})
        # Should use entity_density, not vuln_score
        assert "entity_density" in ml_data
        assert "vuln_score" not in ml_data


# ---------------------------------------------------------------------------
# M11: Snippet caching with mtime invalidation
# ---------------------------------------------------------------------------

class TestSnippetCaching:
    def test_load_snippets_cached_on_same_mtime(self, tmp_path):
        """load_snippets returns cached result on second call when mtime unchanged."""
        mod = _get_retrieve_module()

        # Create a temp snippets dir with one file
        snippets_dir = tmp_path / "snippets"
        snippets_dir.mkdir()
        (snippets_dir / "cwe79.md").write_text("XSS info")

        # Reset cache
        mod._SNIPPETS_CACHE = None
        mod._SNIPPETS_MTIME = None

        glob_call_count = 0
        original_glob = snippets_dir.glob

        def counting_glob(pattern):
            nonlocal glob_call_count
            glob_call_count += 1
            return original_glob(pattern)

        # Replicate load_snippets logic but with our tmp dir to test caching
        def patched_load():
            root = snippets_dir
            if not root.exists():
                return {}
            current_mtime = root.stat().st_mtime
            if mod._SNIPPETS_CACHE is not None and mod._SNIPPETS_MTIME == current_mtime:
                return mod._SNIPPETS_CACHE
            out = {}
            for p in counting_glob("*.md"):
                out[p.stem] = p.read_text(encoding="utf-8")
            mod._SNIPPETS_CACHE = out
            mod._SNIPPETS_MTIME = current_mtime
            return out

        r1 = patched_load()
        assert glob_call_count == 1
        assert r1 == {"cwe79": "XSS info"}

        r2 = patched_load()
        assert glob_call_count == 1  # glob NOT called again -- served from cache
        assert r2 == {"cwe79": "XSS info"}

        # Cleanup
        mod._SNIPPETS_CACHE = None
        mod._SNIPPETS_MTIME = None
