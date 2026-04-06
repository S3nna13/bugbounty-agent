"""WS1 scope-hardening tests — TDD tests for policy bug fixes."""

from __future__ import annotations

import tempfile
from unittest.mock import MagicMock, patch

import pytest

from BUGBOUNTY_AGENT.policy.audit import AuditLog
from BUGBOUNTY_AGENT.policy.engine import PolicyDecision, PolicyEngine
from BUGBOUNTY_AGENT.policy.guards import guard_tool
from BUGBOUNTY_AGENT.policy.schema import ScopeManifest, host_in_scope, url_in_scope


def _manifest(**overrides) -> ScopeManifest:
    """Helper to build a ScopeManifest with sensible defaults."""
    base = {
        "name": "test-engagement",
        "domains": ["example.com"],
        "hosts": [],
        "cidrs": [],
        "out_of_scope_patterns": [],
    }
    base.update(overrides)
    return ScopeManifest.from_dict(base)


# ─── C1: OOS patterns are checked BEFORE in-scope returns ─────────────────


class TestOOSPatternPriority:
    """C1: out_of_scope_patterns must deny even if the host matches in-scope domains."""

    def test_oos_pattern_denies_subdomain_of_in_scope_domain(self):
        """admin.example.com matches *.example.com domain but OOS pattern blocks it."""
        m = _manifest(
            domains=["example.com"],
            out_of_scope_patterns=[r"^admin\."],
        )
        assert host_in_scope(m, "admin.example.com") is False

    def test_oos_pattern_allows_non_matching_subdomains(self):
        """www.example.com is in scope — OOS pattern for admin.* should not block it."""
        m = _manifest(
            domains=["example.com"],
            out_of_scope_patterns=[r"^admin\."],
        )
        assert host_in_scope(m, "www.example.com") is True

    def test_oos_pattern_denies_exact_host_match(self):
        """A host explicitly listed in hosts[] is still denied if OOS pattern matches."""
        m = _manifest(
            hosts=["internal.example.com"],
            out_of_scope_patterns=[r"internal\."],
        )
        assert host_in_scope(m, "internal.example.com") is False


# ─── C2: guard_tool fails closed on exception ─────────────────────────────


class TestGuardToolFailClosed:
    """C2: guard_tool must deny when check_target raises an exception."""

    def test_guard_tool_denies_on_scope_check_exception(self):
        """When policy.check_target() raises, guard_tool returns False (deny)."""
        m = _manifest()
        engine = PolicyEngine(m)
        with tempfile.NamedTemporaryFile(suffix=".jsonl") as f:
            audit = AuditLog(f.name)
            steps: list[str] = []

            # Patch check_target to raise
            with patch.object(engine, "check_target", side_effect=RuntimeError("boom")):
                result = guard_tool(
                    engine, audit, "eng-1", "subfinder", steps, target="evil.com"
                )

            assert result is False
            assert any("scope_check_error" in s or "target_denied" in s for s in steps)

    def test_guard_tool_denies_when_target_out_of_scope(self):
        """H1: guard_tool denies when target IS passed and scope check fails."""
        m = _manifest(domains=["example.com"])
        engine = PolicyEngine(m)
        with tempfile.NamedTemporaryFile(suffix=".jsonl") as f:
            audit = AuditLog(f.name)
            steps: list[str] = []

            result = guard_tool(
                engine, audit, "eng-1", "subfinder", steps, target="evil.com"
            )

            assert result is False
            assert any("target_denied" in s for s in steps)


# ─── M1: url_in_scope rejects non-HTTP schemes ────────────────────────────


class TestURLSchemeValidation:
    """M1: url_in_scope must reject schemes other than http, https, ws, wss."""

    @pytest.mark.parametrize("bad_url", [
        "file:///etc/passwd",
        "gopher://example.com/",
        "ftp://example.com/data",
        "javascript:alert(1)",
        "data:text/html,<h1>pwned</h1>",
    ])
    def test_rejects_dangerous_schemes(self, bad_url: str):
        m = _manifest(domains=["example.com"])
        assert url_in_scope(m, bad_url) is False

    @pytest.mark.parametrize("good_url", [
        "http://example.com/",
        "https://example.com/path",
        "ws://example.com/ws",
        "wss://example.com/ws",
    ])
    def test_accepts_http_and_websocket_schemes(self, good_url: str):
        m = _manifest(domains=["example.com"])
        assert url_in_scope(m, good_url) is True


# ─── L1: sqli_risk field ──────────────────────────────────────────────────


class TestSqliRiskField:
    """L1: ScopeManifest must have sqli_risk with default=2."""

    def test_sqli_risk_default(self):
        m = _manifest()
        assert m.sqli_risk == 2

    def test_sqli_risk_custom(self):
        m = _manifest(sqli_risk=3)
        assert m.sqli_risk == 3

    def test_sqli_risk_validation(self):
        with pytest.raises(Exception):
            _manifest(sqli_risk=0)
        with pytest.raises(Exception):
            _manifest(sqli_risk=4)


# ─── L2: check_target CIDR vs URL routing ─────────────────────────────────


class TestCheckTargetRouting:
    """L2: check_target must not misroute CIDRs as URLs."""

    def test_cidr_not_treated_as_url(self):
        """192.168.1.0/24 should go through host path, not URL path."""
        m = _manifest(cidrs=["192.168.1.0/24"])
        engine = PolicyEngine(m)
        # The CIDR itself isn't a host, but it must not be routed to URL check
        # We verify by patching to see which method is called
        with patch.object(engine, "allow_target_host", wraps=engine.allow_target_host) as mock_host, \
             patch.object(engine, "allow_target_url", wraps=engine.allow_target_url) as mock_url:
            engine.check_target("192.168.1.0/24")
            mock_host.assert_called_once_with("192.168.1.0/24")
            mock_url.assert_not_called()

    def test_url_still_routed_to_url_check(self):
        """https://example.com should still go through URL path."""
        m = _manifest(domains=["example.com"])
        engine = PolicyEngine(m)
        with patch.object(engine, "allow_target_url", wraps=engine.allow_target_url) as mock_url:
            engine.check_target("https://example.com/path")
            mock_url.assert_called_once()

    def test_plain_host_routed_to_host_check(self):
        """A plain hostname with no slash should go through host path."""
        m = _manifest(domains=["example.com"])
        engine = PolicyEngine(m)
        with patch.object(engine, "allow_target_host", wraps=engine.allow_target_host) as mock_host:
            engine.check_target("sub.example.com")
            mock_host.assert_called_once_with("sub.example.com")
