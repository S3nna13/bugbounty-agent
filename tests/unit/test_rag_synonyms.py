"""Tests for RAG query expansion synonyms."""
from BUGBOUNTY_AGENT.rag.retrieve import _expand_query, _SYNONYM_MAP


def test_expand_sqli():
    result = _expand_query("sqli attack")
    assert "sql injection" in result
    assert "sqli" in result
    assert "attack" in result


def test_expand_xss():
    result = _expand_query("xss vulnerability")
    assert "cross-site scripting" in result
    assert "cross site scripting" in result


def test_expand_ssrf():
    result = _expand_query("ssrf")
    assert "server-side request forgery" in result


def test_expand_no_match():
    result = _expand_query("buffer overflow")
    assert result == "buffer overflow"


def test_expand_multiple_abbreviations():
    result = _expand_query("xss and sqli")
    assert "cross-site scripting" in result
    assert "sql injection" in result


def test_expand_case_insensitive():
    result = _expand_query("XSS Attack")
    assert "cross-site scripting" in result


def test_expand_preserves_original_words():
    result = _expand_query("rce in application")
    words = result.split()
    assert "rce" in words
    assert "in" in words
    assert "application" in words
    assert "remote code execution" in result


def test_expand_idor():
    result = _expand_query("idor")
    assert "insecure direct object reference" in result


def test_expand_empty_query():
    result = _expand_query("")
    assert result == ""


def test_synonym_map_has_entries():
    assert len(_SYNONYM_MAP) >= 10
    assert "sqli" in _SYNONYM_MAP
    assert "xss" in _SYNONYM_MAP
    assert "ssrf" in _SYNONYM_MAP
    assert "csrf" in _SYNONYM_MAP
    assert "xxe" in _SYNONYM_MAP


def test_expand_deserialization():
    result = _expand_query("deserialization vulnerability")
    assert "insecure deserialization" in result
    assert "unsafe deserialization" in result
