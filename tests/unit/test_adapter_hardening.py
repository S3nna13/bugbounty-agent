"""Tests for WS10: adapter hardening — shared validators, SSRF prevention, injection guards."""

from __future__ import annotations

import ipaddress
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

# ---------------------------------------------------------------------------
# A6 / C13: validate_domain
# ---------------------------------------------------------------------------


class TestValidateDomain:
    def test_rejects_localhost_no_dot(self):
        from BUGBOUNTY_AGENT.tools.validators import validate_domain

        with pytest.raises(ValueError, match="no TLD"):
            validate_domain("localhost")

    def test_rejects_single_label(self):
        from BUGBOUNTY_AGENT.tools.validators import validate_domain

        with pytest.raises(ValueError, match="no TLD"):
            validate_domain("intranet")

    def test_accepts_example_com(self):
        from BUGBOUNTY_AGENT.tools.validators import validate_domain

        assert validate_domain("example.com") == "example.com"

    def test_accepts_subdomain(self):
        from BUGBOUNTY_AGENT.tools.validators import validate_domain

        assert validate_domain("sub.example.com") == "sub.example.com"

    def test_strips_and_lowercases(self):
        from BUGBOUNTY_AGENT.tools.validators import validate_domain

        assert validate_domain("  Example.COM  ") == "example.com"

    def test_rejects_empty(self):
        from BUGBOUNTY_AGENT.tools.validators import validate_domain

        with pytest.raises(ValueError):
            validate_domain("")

    def test_rejects_too_long(self):
        from BUGBOUNTY_AGENT.tools.validators import validate_domain

        long_domain = "a" * 64 + "." + "b" * 64 + "." + "c" * 64 + "." + "d" * 63
        with pytest.raises(ValueError, match="too long|Invalid"):
            validate_domain(long_domain)

    def test_rejects_special_chars(self):
        from BUGBOUNTY_AGENT.tools.validators import validate_domain

        with pytest.raises(ValueError, match="Invalid domain"):
            validate_domain("example.com; id")


# ---------------------------------------------------------------------------
# A6: validate_url — SSRF prevention
# ---------------------------------------------------------------------------


class TestValidateUrl:
    def test_rejects_private_ip(self):
        from BUGBOUNTY_AGENT.tools.validators import validate_url

        with pytest.raises(ValueError, match="private|loopback"):
            validate_url("http://192.168.1.1/graphql")

    def test_rejects_loopback(self):
        from BUGBOUNTY_AGENT.tools.validators import validate_url

        with pytest.raises(ValueError, match="private|loopback"):
            validate_url("http://127.0.0.1/graphql")

    def test_rejects_file_scheme(self):
        from BUGBOUNTY_AGENT.tools.validators import validate_url

        with pytest.raises(ValueError, match="Invalid URL scheme"):
            validate_url("file:///etc/passwd")

    def test_accepts_https(self):
        from BUGBOUNTY_AGENT.tools.validators import validate_url

        result = validate_url("https://example.com/graphql")
        assert result == "https://example.com/graphql"

    def test_accepts_http(self):
        from BUGBOUNTY_AGENT.tools.validators import validate_url

        result = validate_url("http://example.com/api")
        assert result == "http://example.com/api"

    def test_rejects_no_hostname(self):
        from BUGBOUNTY_AGENT.tools.validators import validate_url

        with pytest.raises(ValueError, match="no hostname"):
            validate_url("http://")

    def test_rejects_link_local_ip(self):
        from BUGBOUNTY_AGENT.tools.validators import validate_url

        with pytest.raises(ValueError, match="private|loopback"):
            validate_url("http://169.254.169.254/latest/meta-data/")


# ---------------------------------------------------------------------------
# A6 / H23: validate_ports
# ---------------------------------------------------------------------------


class TestValidatePorts:
    def test_rejects_injection_attempt(self):
        from BUGBOUNTY_AGENT.tools.validators import validate_ports

        with pytest.raises(ValueError, match="Invalid ports"):
            validate_ports("80;id")

    def test_accepts_comma_separated(self):
        from BUGBOUNTY_AGENT.tools.validators import validate_ports

        assert validate_ports("80,443,8080") == "80,443,8080"

    def test_accepts_top_n(self):
        from BUGBOUNTY_AGENT.tools.validators import validate_ports

        assert validate_ports("top-100") == "top-100"

    def test_accepts_range(self):
        from BUGBOUNTY_AGENT.tools.validators import validate_ports

        assert validate_ports("80-443") == "80-443"

    def test_rejects_shell_metachar(self):
        from BUGBOUNTY_AGENT.tools.validators import validate_ports

        with pytest.raises(ValueError):
            validate_ports("80 && curl evil.com")


# ---------------------------------------------------------------------------
# L11: _looks_like_ip handles IPv6
# ---------------------------------------------------------------------------


class TestLooksLikeIp:
    def test_ipv4(self):
        from BUGBOUNTY_AGENT.tools.adapters.threat_intel import _looks_like_ip

        assert _looks_like_ip("192.168.1.1") is True

    def test_ipv6(self):
        from BUGBOUNTY_AGENT.tools.adapters.threat_intel import _looks_like_ip

        assert _looks_like_ip("2001:db8::1") is True

    def test_ipv6_loopback(self):
        from BUGBOUNTY_AGENT.tools.adapters.threat_intel import _looks_like_ip

        assert _looks_like_ip("::1") is True

    def test_domain_returns_false(self):
        from BUGBOUNTY_AGENT.tools.adapters.threat_intel import _looks_like_ip

        assert _looks_like_ip("example.com") is False


# ---------------------------------------------------------------------------
# C13: recon.py uses shared validator (rejects single-label)
# ---------------------------------------------------------------------------


class TestReconDomainValidation:
    def test_recon_rejects_localhost(self):
        from BUGBOUNTY_AGENT.tools.adapters.recon import _validate_domain

        with pytest.raises(ValueError):
            _validate_domain("localhost")


# ---------------------------------------------------------------------------
# H21: gau validates domain
# ---------------------------------------------------------------------------


class TestGauDomainValidation:
    def test_gau_rejects_invalid_domain(self):
        from BUGBOUNTY_AGENT.tools.adapters.url_enum import run_gau

        with pytest.raises(ValueError):
            run_gau("localhost", Path("/tmp/out"))


# ---------------------------------------------------------------------------
# H22: graphql-cop validates URL
# ---------------------------------------------------------------------------


class TestGraphqlCopUrlValidation:
    def test_rejects_private_ip(self):
        from BUGBOUNTY_AGENT.tools.adapters.graphql import run_graphql_cop

        with pytest.raises(ValueError, match="private|loopback"):
            run_graphql_cop("http://127.0.0.1/graphql", Path("/tmp/out"))

    def test_rejects_file_scheme(self):
        from BUGBOUNTY_AGENT.tools.adapters.graphql import run_graphql_cop

        with pytest.raises(ValueError, match="Invalid URL scheme"):
            run_graphql_cop("file:///etc/passwd", Path("/tmp/out"))


# ---------------------------------------------------------------------------
# H23: naabu ports validation
# ---------------------------------------------------------------------------


class TestNaabuPortsValidation:
    def test_rejects_injection(self):
        from BUGBOUNTY_AGENT.tools.adapters.ports import run_naabu

        with pytest.raises(ValueError, match="Invalid ports"):
            run_naabu(Path("/tmp/hosts.txt"), Path("/tmp/out"), ports="80;id")


# ---------------------------------------------------------------------------
# H24: VT API key no longer accessed via private attr
# ---------------------------------------------------------------------------


class TestVtApiKeyHandling:
    def test_vt_lookup_uses_explicit_key(self):
        """_vt_lookup should accept api_key parameter, not access client._apikey."""
        from BUGBOUNTY_AGENT.tools.adapters.threat_intel import _vt_lookup

        import inspect
        sig = inspect.signature(_vt_lookup)
        assert "api_key" in sig.parameters, \
            "_vt_lookup must accept api_key as an explicit parameter"


# ---------------------------------------------------------------------------
# M18: merge_katana_urls scope check
# ---------------------------------------------------------------------------


class TestMergeKatanaScope:
    def test_scope_check_filters_urls(self, tmp_path):
        import json
        from BUGBOUNTY_AGENT.tools.adapters.crawl import merge_katana_urls

        katana_jsonl = tmp_path / "katana.jsonl"
        urls_file = tmp_path / "urls.txt"
        urls_file.write_text("")

        entries = [
            {"endpoint": "https://example.com/page1"},
            {"endpoint": "https://evil.com/page2"},
            {"endpoint": "https://example.com/page3"},
        ]
        katana_jsonl.write_text("\n".join(json.dumps(e) for e in entries))

        def scope_ok(url: str) -> bool:
            return "example.com" in url

        count = merge_katana_urls(katana_jsonl, urls_file, scope_check_fn=scope_ok)
        assert count == 2
        content = urls_file.read_text()
        assert "https://evil.com/page2" not in content
        assert "https://example.com/page1" in content

    def test_no_scope_fn_passes_all(self, tmp_path):
        import json
        from BUGBOUNTY_AGENT.tools.adapters.crawl import merge_katana_urls

        katana_jsonl = tmp_path / "katana.jsonl"
        urls_file = tmp_path / "urls.txt"
        urls_file.write_text("")

        entries = [
            {"endpoint": "https://example.com/page1"},
            {"endpoint": "https://other.com/page2"},
        ]
        katana_jsonl.write_text("\n".join(json.dumps(e) for e in entries))

        count = merge_katana_urls(katana_jsonl, urls_file)
        assert count == 2


# ---------------------------------------------------------------------------
# M20: xss.py rate_limit=0 no ZeroDivisionError
# ---------------------------------------------------------------------------


class TestDalfoxRateLimitZero:
    def test_rate_limit_zero_no_crash(self, tmp_path):
        from BUGBOUNTY_AGENT.tools.adapters.xss import run_dalfox

        urls_file = tmp_path / "urls.txt"
        urls_file.write_text("https://example.com/?x=1\n")
        mock_result = MagicMock(exit_code=0, argv=["dalfox"])
        with patch("BUGBOUNTY_AGENT.tools.adapters.xss.which_or_raise", return_value="dalfox"), \
             patch("BUGBOUNTY_AGENT.tools.adapters.xss.run_tool", return_value=mock_result) as mock_run:
            run_dalfox(urls_file, tmp_path, rate_limit=0)
            argv = mock_run.call_args[0][0]
            # rate_limit=0 should NOT produce --delay
            assert "--delay" not in argv


# ---------------------------------------------------------------------------
# M21: unimplemented tools removed from allowlist
# ---------------------------------------------------------------------------


class TestToolAllowlist:
    def test_unimplemented_tools_removed(self):
        from BUGBOUNTY_AGENT.tools.runner import TOOL_BINARY_ALLOWLIST

        removed = {"nmap", "ffuf", "feroxbuster", "wfuzz", "amass", "theHarvester", "nikto"}
        for tool in removed:
            assert tool not in TOOL_BINARY_ALLOWLIST, \
                f"{tool} should be removed from allowlist (no adapter)"
