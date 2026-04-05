"""Optional ML triage stubs."""

from BUGBOUNTY_AGENT.ml.triage import score_snippet_local, triage_available


def test_triage_graceful_without_torch():
    # score_snippet_local now returns a float via heuristic fallback (not None)
    result = score_snippet_local("code")
    assert result is None or isinstance(result, float)
    assert isinstance(triage_available(), bool)


def test_score_snippet_returns_float_for_nonempty():
    result = score_snippet_local("SQL injection vulnerability")
    assert isinstance(result, float)
    assert 0.0 <= result <= 1.0
