from unittest.mock import MagicMock
from BUGBOUNTY_AGENT.policy.guards import guard_tool


def test_empty_string_target_is_denied():
    """Empty-string target must NOT silently bypass scope check."""
    policy = MagicMock()
    policy.allow_tool.return_value = MagicMock(allowed=True, reason="ok")
    audit = MagicMock()
    steps: list[str] = []

    result = guard_tool(policy, audit, "eng-1", "nuclei", steps, target="")
    assert result is False
    assert any("empty_target" in s for s in steps)
    audit.append.assert_called_once()
    call_args = audit.append.call_args
    assert call_args[0][0] == "target_denied"
    assert call_args[0][1]["reason"] == "empty_target"


def test_none_target_passes_when_no_scope_required():
    """None target with no host/domain should still pass (backward compat)."""
    policy = MagicMock()
    policy.allow_tool.return_value = MagicMock(allowed=True, reason="ok")
    audit = MagicMock()
    steps: list[str] = []

    result = guard_tool(policy, audit, "eng-1", "subfinder", steps)
    assert result is True


def test_whitespace_only_target_is_denied():
    """Whitespace-only target must be rejected like empty string."""
    policy = MagicMock()
    policy.allow_tool.return_value = MagicMock(allowed=True, reason="ok")
    audit = MagicMock()
    steps: list[str] = []

    result = guard_tool(policy, audit, "eng-1", "nuclei", steps, target="   ")
    assert result is False
