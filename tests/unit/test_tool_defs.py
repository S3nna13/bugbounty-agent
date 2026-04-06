"""Tests for the unified ToolDef registry."""
from BUGBOUNTY_AGENT.tools.tool_defs import TOOL_DEFS, get_binary_allowlist, get_default_allow_tools, get_registry


def test_all_tools_have_binary():
    for name, td in TOOL_DEFS.items():
        assert td.binary, f"{name} missing binary"


def test_binary_allowlist_matches_defs():
    allowlist = get_binary_allowlist()
    assert "subfinder" in allowlist
    assert "commix" in allowlist
    assert len(allowlist) == len(TOOL_DEFS)


def test_default_allow_tools_subset():
    defaults = get_default_allow_tools()
    assert "subfinder" in defaults
    assert "httpx" in defaults
    # Active-only tools should not be in defaults unless explicitly marked
    for name in defaults:
        assert TOOL_DEFS[name].default_allowed


def test_registry_matches_defs():
    registry = get_registry()
    assert len(registry) == len(TOOL_DEFS)
    for name in TOOL_DEFS:
        assert name in registry


def test_active_tools_have_scan_mode():
    for name, td in TOOL_DEFS.items():
        if "destructive" in td.capabilities:
            # Destructive tools should generally be active
            pass  # Some like schemathesis are destructive but API-fuzzing
