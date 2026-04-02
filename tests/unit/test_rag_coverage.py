"""Tests for rag/retrieve.py."""
from __future__ import annotations

import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

# The __init__.py shadows the module name with the function, so use sys.modules
import BUGBOUNTY_AGENT.rag.retrieve  # noqa: F401
rag_mod = sys.modules["BUGBOUNTY_AGENT.rag.retrieve"]

from BUGBOUNTY_AGENT.rag.retrieve import (
    _expand_query,
    _keyword_retrieve,
    load_snippets,
)


class TestExpandQuery:
    def test_sqli_expansion(self) -> None:
        result = _expand_query("sqli attack")
        assert "sql injection" in result

    def test_xss_expansion(self) -> None:
        result = _expand_query("xss payload")
        assert "cross-site scripting" in result

    def test_ssrf_expansion(self) -> None:
        result = _expand_query("ssrf bypass")
        assert "server-side request forgery" in result

    def test_no_expansion_needed(self) -> None:
        result = _expand_query("buffer overflow")
        assert result == "buffer overflow"

    def test_multiple_expansions(self) -> None:
        result = _expand_query("sqli xss")
        assert "sql injection" in result
        assert "cross-site scripting" in result

    def test_case_insensitive(self) -> None:
        result = _expand_query("SQLI")
        assert "sql injection" in result


class TestLoadSnippets:
    def test_loads_from_snippets_dir(self) -> None:
        snippets = load_snippets()
        assert isinstance(snippets, dict)


class TestBuildVectorIndex:
    def _reset_globals(self) -> None:
        rag_mod._INDEX_BUILT = False
        rag_mod._CHROMA_CLIENT = None
        rag_mod._CHROMA_COLLECTION = None

    def test_no_chromadb(self) -> None:
        self._reset_globals()
        with patch.dict("sys.modules", {"chromadb": None}):
            result = rag_mod.build_vector_index()
        assert result is False
        assert rag_mod._INDEX_BUILT is True
        self._reset_globals()

    def test_already_built_with_collection(self) -> None:
        rag_mod._INDEX_BUILT = True
        rag_mod._CHROMA_COLLECTION = MagicMock()
        result = rag_mod.build_vector_index()
        assert result is True
        self._reset_globals()

    def test_already_built_no_collection(self) -> None:
        rag_mod._INDEX_BUILT = True
        rag_mod._CHROMA_COLLECTION = None
        result = rag_mod.build_vector_index()
        assert result is False
        self._reset_globals()

    def test_chromadb_exception(self) -> None:
        self._reset_globals()
        mock_chromadb = MagicMock()
        mock_chromadb.PersistentClient.side_effect = RuntimeError("disk full")
        with patch.dict("sys.modules", {"chromadb": mock_chromadb}):
            result = rag_mod.build_vector_index()
        assert result is False
        self._reset_globals()


class TestChromaRetrieve:
    def _reset_globals(self) -> None:
        rag_mod._INDEX_BUILT = False
        rag_mod._CHROMA_CLIENT = None
        rag_mod._CHROMA_COLLECTION = None

    def test_no_collection_returns_none(self) -> None:
        rag_mod._INDEX_BUILT = True
        rag_mod._CHROMA_COLLECTION = None
        result = rag_mod._chroma_retrieve("test query", 3)
        assert result is None
        self._reset_globals()

    def test_successful_retrieval(self) -> None:
        rag_mod._INDEX_BUILT = True
        mock_collection = MagicMock()
        mock_collection.count.return_value = 5
        mock_collection.query.return_value = {
            "ids": [["cwe-79", "cwe-89"]],
            "documents": [["XSS content", "SQLi content"]],
            "distances": [[0.1, 0.2]],
        }
        rag_mod._CHROMA_COLLECTION = mock_collection

        mock_model = MagicMock()
        mock_model.encode.return_value = MagicMock(tolist=MagicMock(return_value=[[0.1, 0.2]]))

        with patch.object(rag_mod, "_get_model", return_value=mock_model):
            result = rag_mod._chroma_retrieve("xss", 3)

        assert result is not None
        assert len(result) == 2
        assert result[0][0] == "cwe-79"
        self._reset_globals()

    def test_low_similarity_filtered(self) -> None:
        rag_mod._INDEX_BUILT = True
        mock_collection = MagicMock()
        mock_collection.count.return_value = 2
        mock_collection.query.return_value = {
            "ids": [["cwe-79"]],
            "documents": [["XSS content"]],
            "distances": [[0.9]],
        }
        rag_mod._CHROMA_COLLECTION = mock_collection

        mock_model = MagicMock()
        mock_model.encode.return_value = MagicMock(tolist=MagicMock(return_value=[[0.1]]))

        with patch.object(rag_mod, "_get_model", return_value=mock_model):
            result = rag_mod._chroma_retrieve("totally unrelated", 3, similarity_threshold=0.6)

        assert result is None
        self._reset_globals()

    def test_exception_returns_none(self) -> None:
        rag_mod._INDEX_BUILT = True
        rag_mod._CHROMA_COLLECTION = MagicMock()

        with patch.object(rag_mod, "_get_model", side_effect=RuntimeError("bad")):
            result = rag_mod._chroma_retrieve("test", 3)

        assert result is None
        self._reset_globals()


class TestKeywordRetrieve:
    def test_returns_list(self) -> None:
        result = _keyword_retrieve("sql injection", 3)
        assert isinstance(result, list)
        for item in result:
            assert isinstance(item, tuple)
            assert len(item) == 2

    def test_with_matching_query(self) -> None:
        with patch.object(rag_mod, "load_snippets", return_value={
            "cwe-79": "Cross-site scripting XSS vulnerability",
            "cwe-89": "SQL injection vulnerability",
        }):
            result = _keyword_retrieve("sql injection", 2)
        assert len(result) > 0
        assert result[0][0] == "cwe-89"

    def test_no_matches_returns_top_k(self) -> None:
        with patch.object(rag_mod, "load_snippets", return_value={
            "cwe-79": "XSS",
            "cwe-89": "SQLi",
        }):
            result = _keyword_retrieve("zzzzz", 2)
        assert len(result) == 2


class TestRetrieve:
    def _reset_globals(self) -> None:
        rag_mod._INDEX_BUILT = False
        rag_mod._CHROMA_CLIENT = None
        rag_mod._CHROMA_COLLECTION = None

    def test_falls_back_to_keyword(self) -> None:
        rag_mod._INDEX_BUILT = True
        rag_mod._CHROMA_COLLECTION = None

        result = rag_mod.retrieve("sql injection", top_k=3)
        assert isinstance(result, list)
        self._reset_globals()

    def test_uses_chroma_when_available(self) -> None:
        chroma_results = [("cwe-89", "SQL injection content")]
        with patch.object(rag_mod, "_chroma_retrieve", return_value=chroma_results):
            result = rag_mod.retrieve("sql injection", top_k=3)
        assert result == chroma_results

    def test_query_expansion_applied(self) -> None:
        with patch.object(rag_mod, "_chroma_retrieve", return_value=None):
            with patch.object(rag_mod, "_keyword_retrieve", return_value=[]) as mock_kw:
                rag_mod.retrieve("sqli", top_k=3)

        call_args = mock_kw.call_args[0][0]
        assert "sql injection" in call_args
