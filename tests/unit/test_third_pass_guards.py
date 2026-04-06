"""Third-pass guard tests: verify structural safety invariants in scan.py and schema.py."""

from __future__ import annotations


def test_crlfuzz_requires_active_approved():
    """CRLFuzz should not run in passive_safe mode."""
    # This is a structural assertion - read scan.py and check the condition
    import inspect
    from BUGBOUNTY_AGENT.orchestrator.nodes import scan
    source = inspect.getsource(scan.make_scan_node)
    # Find crlfuzz block - it should contain active_approved
    crlf_idx = source.find("crlf_enabled")
    assert crlf_idx > 0
    block = source[crlf_idx:crlf_idx+200]
    assert "active_approved" in block, "CRLFuzz block missing active_approved gate"


def test_oos_cache_bounded():
    """OOS pattern cache should be bounded (lru_cache)."""
    from BUGBOUNTY_AGENT.policy.schema import _compiled_oos_patterns
    assert hasattr(_compiled_oos_patterns, 'cache_info'), "Should be lru_cache decorated"
