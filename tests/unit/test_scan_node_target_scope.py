"""Tests for per-invocation target scope validation in scan nodes."""

from unittest.mock import MagicMock

from BUGBOUNTY_AGENT.policy.guards import guard_tool


def test_guard_tool_denies_oos_target():
    """guard_tool with an out-of-scope target must deny."""
    policy = MagicMock()
    policy.allow_tool.return_value = MagicMock(allowed=True, reason="ok")
    policy.check_target.return_value = MagicMock(allowed=False, reason="target_out_of_scope")
    audit = MagicMock()
    steps: list[str] = []

    result = guard_tool(policy, audit, "eng-1", "graphql-cop", steps, target="https://evil.com/graphql")
    assert result is False
    assert any("target_denied" in s for s in steps)
