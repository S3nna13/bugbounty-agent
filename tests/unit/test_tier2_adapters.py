"""Tests for Tier 2 tool adapters: alterx, wafw00f, nomore403, osv-scanner, subzy, notify."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

# ---------------------------------------------------------------------------
# alterx
# ---------------------------------------------------------------------------

from BUGBOUNTY_AGENT.tools.adapters.alterx import run_alterx


class TestRunAlterx:
    @patch("BUGBOUNTY_AGENT.tools.adapters.alterx.run_tool")
    @patch("BUGBOUNTY_AGENT.tools.adapters.alterx.which_or_raise", return_value="/usr/bin/alterx")
    def test_basic_invocation(self, mock_which: MagicMock, mock_run: MagicMock, tmp_path: Path) -> None:
        mock_run.return_value = MagicMock(exit_code=0)
        run_alterx("example.com", tmp_path)
        mock_which.assert_called_once_with("alterx")
        argv = mock_run.call_args[0][0]
        assert "/usr/bin/alterx" in argv
        assert "-d" in argv
        assert "example.com" in argv
        assert "-o" in argv

    @patch("BUGBOUNTY_AGENT.tools.adapters.alterx.run_tool")
    @patch("BUGBOUNTY_AGENT.tools.adapters.alterx.which_or_raise", return_value="/usr/bin/alterx")
    def test_domain_validated(self, mock_which: MagicMock, mock_run: MagicMock, tmp_path: Path) -> None:
        mock_run.return_value = MagicMock(exit_code=0)
        run_alterx("  EXAMPLE.COM  ", tmp_path)
        argv = mock_run.call_args[0][0]
        assert "example.com" in argv  # sanitized

    def test_invalid_domain_raises(self, tmp_path: Path) -> None:
        with pytest.raises(ValueError, match="Invalid domain"):
            run_alterx("", tmp_path)

    def test_no_tld_raises(self, tmp_path: Path) -> None:
        with pytest.raises(ValueError, match="Invalid domain"):
            run_alterx("localhost", tmp_path)


# ---------------------------------------------------------------------------
# wafw00f
# ---------------------------------------------------------------------------

from BUGBOUNTY_AGENT.tools.adapters.wafw00f import parse_wafw00f, run_wafw00f


class TestRunWafw00f:
    @patch("BUGBOUNTY_AGENT.tools.adapters.wafw00f.run_tool")
    @patch("BUGBOUNTY_AGENT.tools.adapters.wafw00f.which_or_raise", return_value="/usr/bin/wafw00f")
    def test_basic_invocation(self, mock_which: MagicMock, mock_run: MagicMock, tmp_path: Path) -> None:
        mock_run.return_value = MagicMock(exit_code=0)
        run_wafw00f("https://example.com", tmp_path)
        mock_which.assert_called_once_with("wafw00f")
        argv = mock_run.call_args[0][0]
        assert "https://example.com" in argv
        assert "-f" in argv
        assert "json" in argv

    def test_invalid_url_raises(self, tmp_path: Path) -> None:
        with pytest.raises(ValueError):
            run_wafw00f("ftp://bad.com", tmp_path)

    def test_private_ip_raises(self, tmp_path: Path) -> None:
        with pytest.raises(ValueError, match="private"):
            run_wafw00f("http://192.168.1.1", tmp_path)


class TestParseWafw00f:
    def test_waf_detected_list(self, tmp_path: Path) -> None:
        out = tmp_path / "wafw00f.json"
        out.write_text(json.dumps([{"firewall": "Cloudflare", "manufacturer": "Cloudflare Inc."}]))
        result = parse_wafw00f(out)
        assert result is not None
        assert result["firewall"] == "Cloudflare"

    def test_no_waf_list(self, tmp_path: Path) -> None:
        out = tmp_path / "wafw00f.json"
        out.write_text(json.dumps([{"firewall": "None"}]))
        result = parse_wafw00f(out)
        assert result is None

    def test_waf_detected_dict(self, tmp_path: Path) -> None:
        out = tmp_path / "wafw00f.json"
        out.write_text(json.dumps({"firewall": "Akamai", "manufacturer": "Akamai"}))
        result = parse_wafw00f(out)
        assert result is not None
        assert result["firewall"] == "Akamai"

    def test_missing_file(self, tmp_path: Path) -> None:
        result = parse_wafw00f(tmp_path / "nonexistent.json")
        assert result is None

    def test_invalid_json(self, tmp_path: Path) -> None:
        out = tmp_path / "wafw00f.json"
        out.write_text("not json at all")
        result = parse_wafw00f(out)
        assert result is None

    def test_empty_firewall_field(self, tmp_path: Path) -> None:
        out = tmp_path / "wafw00f.json"
        out.write_text(json.dumps([{"firewall": ""}]))
        result = parse_wafw00f(out)
        assert result is None


# ---------------------------------------------------------------------------
# nomore403
# ---------------------------------------------------------------------------

from BUGBOUNTY_AGENT.tools.adapters.nomore403 import run_nomore403


class TestRunNomore403:
    @patch("BUGBOUNTY_AGENT.tools.adapters.nomore403.run_tool")
    @patch("BUGBOUNTY_AGENT.tools.adapters.nomore403.which_or_raise", return_value="/usr/bin/nomore403")
    def test_basic_invocation(self, mock_which: MagicMock, mock_run: MagicMock, tmp_path: Path) -> None:
        mock_run.return_value = MagicMock(exit_code=0)
        run_nomore403("https://example.com/admin", tmp_path)
        mock_which.assert_called_once_with("nomore403")
        argv = mock_run.call_args[0][0]
        assert "https://example.com/admin" in argv
        assert "-u" in argv
        assert "-o" in argv

    def test_invalid_url_raises(self, tmp_path: Path) -> None:
        with pytest.raises(ValueError):
            run_nomore403("not-a-url", tmp_path)

    def test_private_ip_raises(self, tmp_path: Path) -> None:
        with pytest.raises(ValueError, match="private"):
            run_nomore403("http://10.0.0.1/secret", tmp_path)


# ---------------------------------------------------------------------------
# osv-scanner
# ---------------------------------------------------------------------------

from BUGBOUNTY_AGENT.tools.adapters.osv_scanner import run_osv_scanner


class TestRunOsvScanner:
    @patch("BUGBOUNTY_AGENT.tools.adapters.osv_scanner.run_tool")
    @patch("BUGBOUNTY_AGENT.tools.adapters.osv_scanner.which_or_raise", return_value="/usr/bin/osv-scanner")
    def test_recursive_scan(self, mock_which: MagicMock, mock_run: MagicMock, tmp_path: Path) -> None:
        mock_run.return_value = MagicMock(exit_code=0)
        run_osv_scanner(tmp_path / "project", tmp_path)
        mock_which.assert_called_once_with("osv-scanner")
        argv = mock_run.call_args[0][0]
        assert "--json" in argv
        assert "-r" in argv
        assert str(tmp_path / "project") in argv

    @patch("BUGBOUNTY_AGENT.tools.adapters.osv_scanner.run_tool")
    @patch("BUGBOUNTY_AGENT.tools.adapters.osv_scanner.which_or_raise", return_value="/usr/bin/osv-scanner")
    def test_lockfile_mode(self, mock_which: MagicMock, mock_run: MagicMock, tmp_path: Path) -> None:
        mock_run.return_value = MagicMock(exit_code=0)
        run_osv_scanner(tmp_path, tmp_path, lockfile="requirements.txt:path/to/requirements.txt")
        argv = mock_run.call_args[0][0]
        assert "--lockfile" in argv
        assert "requirements.txt:path/to/requirements.txt" in argv
        assert "-r" not in argv

    @patch("BUGBOUNTY_AGENT.tools.adapters.osv_scanner.run_tool")
    @patch("BUGBOUNTY_AGENT.tools.adapters.osv_scanner.which_or_raise", return_value="/usr/bin/osv-scanner")
    def test_output_path(self, mock_which: MagicMock, mock_run: MagicMock, tmp_path: Path) -> None:
        mock_run.return_value = MagicMock(exit_code=0)
        run_osv_scanner(tmp_path, tmp_path)
        argv = mock_run.call_args[0][0]
        assert "-o" in argv
        idx = argv.index("-o")
        assert "osv-scanner.json" in argv[idx + 1]


# ---------------------------------------------------------------------------
# subzy
# ---------------------------------------------------------------------------

from BUGBOUNTY_AGENT.tools.adapters.subzy import run_subzy


class TestRunSubzy:
    @patch("BUGBOUNTY_AGENT.tools.adapters.subzy.run_tool")
    @patch("BUGBOUNTY_AGENT.tools.adapters.subzy.which_or_raise", return_value="/usr/bin/subzy")
    def test_basic_invocation(self, mock_which: MagicMock, mock_run: MagicMock, tmp_path: Path) -> None:
        hosts = tmp_path / "hosts.txt"
        hosts.write_text("sub1.example.com\nsub2.example.com\n")
        mock_run.return_value = MagicMock(exit_code=0)
        run_subzy(hosts, tmp_path)
        mock_which.assert_called_once_with("subzy")
        argv = mock_run.call_args[0][0]
        assert "run" in argv
        assert "--targets" in argv
        assert str(hosts) in argv
        assert "--output" in argv

    @patch("BUGBOUNTY_AGENT.tools.adapters.subzy.run_tool")
    @patch("BUGBOUNTY_AGENT.tools.adapters.subzy.which_or_raise", return_value="/usr/bin/subzy")
    def test_timeout_forwarded(self, mock_which: MagicMock, mock_run: MagicMock, tmp_path: Path) -> None:
        hosts = tmp_path / "hosts.txt"
        hosts.write_text("example.com\n")
        mock_run.return_value = MagicMock(exit_code=0)
        run_subzy(hosts, tmp_path, timeout=300)
        kwargs = mock_run.call_args[1]
        assert kwargs["timeout_sec"] == 300.0


# ---------------------------------------------------------------------------
# notify (ProjectDiscovery)
# ---------------------------------------------------------------------------

from BUGBOUNTY_AGENT.tools.adapters.notify_pd import send_notify


class TestSendNotify:
    @patch("BUGBOUNTY_AGENT.tools.adapters.notify_pd.run_tool")
    @patch("BUGBOUNTY_AGENT.tools.adapters.notify_pd.which_or_raise", return_value="/usr/bin/notify")
    def test_basic_invocation(self, mock_which: MagicMock, mock_run: MagicMock, tmp_path: Path) -> None:
        mock_run.return_value = MagicMock(exit_code=0)
        send_notify("Found XSS on example.com", tmp_path)
        mock_which.assert_called_once_with("notify")
        argv = mock_run.call_args[0][0]
        assert "-silent" in argv
        assert "-i" in argv
        # Message file should have been written
        msg_file = tmp_path / "notify_input.txt"
        assert msg_file.read_text() == "Found XSS on example.com"

    @patch("BUGBOUNTY_AGENT.tools.adapters.notify_pd.run_tool")
    @patch("BUGBOUNTY_AGENT.tools.adapters.notify_pd.which_or_raise", return_value="/usr/bin/notify")
    def test_with_provider_config(self, mock_which: MagicMock, mock_run: MagicMock, tmp_path: Path) -> None:
        mock_run.return_value = MagicMock(exit_code=0)
        send_notify("alert", tmp_path, provider_config="/etc/notify/slack.yaml")
        argv = mock_run.call_args[0][0]
        assert "-provider-config" in argv
        assert "/etc/notify/slack.yaml" in argv

    def test_empty_message_raises(self, tmp_path: Path) -> None:
        with pytest.raises(ValueError, match="empty"):
            send_notify("", tmp_path)

    def test_whitespace_message_raises(self, tmp_path: Path) -> None:
        with pytest.raises(ValueError, match="empty"):
            send_notify("   ", tmp_path)
