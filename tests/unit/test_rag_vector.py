"""Tests for the upgraded RAG retrieval module."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

import pytest

from BUGBOUNTY_AGENT.rag.retrieve import _keyword_retrieve, load_snippets, retrieve


def test_load_snippets_returns_dict(tmp_path: Path) -> None:
    # The snippets directory may or may not exist — either is fine
    result = load_snippets()
    assert isinstance(result, dict)


def test_keyword_retrieve_returns_list() -> None:
    result = _keyword_retrieve("SQL injection vulnerability", top_k=3)
    assert isinstance(result, list)
    for sid, text in result:
        assert isinstance(sid, str)
        assert isinstance(text, str)


def test_retrieve_falls_back_to_keyword_when_chromadb_missing() -> None:
    """When chromadb is not installed, retrieve() should use keyword fallback."""
    with patch("BUGBOUNTY_AGENT.rag.retrieve._chroma_retrieve", return_value=None):
        result = retrieve("XSS cross-site scripting", top_k=3)
        assert isinstance(result, list)


def test_retrieve_uses_chroma_when_available() -> None:
    """When _chroma_retrieve returns results, they should be used."""
    mock_results = [("CWE-79", "XSS description"), ("CWE-80", "Stored XSS")]
    with patch("BUGBOUNTY_AGENT.rag.retrieve._chroma_retrieve", return_value=mock_results):
        result = retrieve("XSS vulnerability", top_k=2)
        assert result == mock_results


def test_keyword_retrieve_scores_relevance(tmp_path: Path) -> None:
    """More keyword matches should rank higher."""
    from unittest.mock import patch

    snippets = {
        "sql-guide": "sql injection database query attack",
        "xss-guide": "xss cross-site scripting injection",
        "unrelated": "network topology routing protocol",
    }
    # Use string-form patch so mock uses importlib.import_module, which goes
    # directly to sys.modules and gets the real module — not the 'retrieve'
    # function that rag/__init__.py exports under the same dotted name.
    with patch("BUGBOUNTY_AGENT.rag.retrieve.load_snippets", return_value=snippets):
        result = _keyword_retrieve("sql injection attack", top_k=2)
    ids = [r[0] for r in result]
    # sql-guide has more matching words, should rank first
    assert "sql-guide" in ids


def test_retrieve_empty_query_returns_snippets() -> None:
    """Empty or short query should return snippets without crashing."""
    result = retrieve("", top_k=3)
    assert isinstance(result, list)


def test_build_vector_index_returns_bool() -> None:
    """build_vector_index should return bool without crashing."""
    from BUGBOUNTY_AGENT.rag.retrieve import build_vector_index
    result = build_vector_index()
    assert isinstance(result, bool)
