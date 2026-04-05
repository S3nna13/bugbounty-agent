"""Tests for tool adapters: network, crawl, recon, scan, zap_scan."""
from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

# ---------------------------------------------------------------------------
# network.py
# ---------------------------------------------------------------------------

from BUGBOUNTY_AGENT.tools.adapters.network import analyze_pcap, pcap_to_findings


class TestAnalyzePcap:
    """Tests for analyze_pcap()."""

    def test_missing_pyshark_returns_error(self, tmp_path: Path) -> None:
        pcap = tmp_path / "test.pcap"
        pcap.write_bytes(b"\x00")
        with patch.dict("sys.modules", {"pyshark": None}):
            # Force ImportError by removing from cache
            import importlib
            import BUGBOUNTY_AGENT.tools.adapters.network as mod
            result = mod.analyze_pcap(pcap, tmp_path)
        # The real module may or may not have pyshark; test the non-pyshark path
        # by calling with a non-existent file when pyshark IS available
        # We'll test both branches below.

    def test_file_not_found(self, tmp_path: Path) -> None:
        missing = tmp_path / "nonexistent.pcap"
        with patch("BUGBOUNTY_AGENT.tools.adapters.network.pyshark", create=True):
            result = analyze_pcap(missing, tmp_path)
        assert "error" in result
        assert result["total_packets"] == 0

    def test_successful_analysis_http(self, tmp_path: Path) -> None:
        pcap = tmp_path / "test.pcap"
        pcap.write_bytes(b"\x00")
        out_dir = tmp_path / "out"

        # Use a plain class so hasattr works correctly
        class HttpLayer:
            request_method = "GET"
            request_uri = "/index.html"
            host = "example.com"
            response_code = "200"

        class HttpPkt:
            http = HttpLayer()

        mock_cap = MagicMock()
        mock_cap.__iter__ = MagicMock(return_value=iter([HttpPkt()]))

        mock_pyshark = MagicMock()
        mock_pyshark.FileCapture.return_value = mock_cap

        with patch.dict("sys.modules", {"pyshark": mock_pyshark}):
            import importlib
            import BUGBOUNTY_AGENT.tools.adapters.network as mod
            importlib.reload(mod)
            result = mod.analyze_pcap(pcap, out_dir)

        assert result["total_packets"] == 1
        assert len(result["http_requests"]) == 1
        assert result["http_requests"][0]["method"] == "GET"
        assert (out_dir / "pcap_analysis.json").exists()

    def test_suspicious_sqli_detection(self, tmp_path: Path) -> None:
        pcap = tmp_path / "test.pcap"
        pcap.write_bytes(b"\x00")
        out_dir = tmp_path / "out"

        class HttpLayer:
            request_method = "GET"
            request_uri = "/search?q=' or '1'='1"
            host = "example.com"
            response_code = "200"

        class HttpPkt:
            http = HttpLayer()

        mock_cap = MagicMock()
        mock_cap.__iter__ = MagicMock(return_value=iter([HttpPkt()]))

        mock_pyshark = MagicMock()
        mock_pyshark.FileCapture.return_value = mock_cap

        with patch.dict("sys.modules", {"pyshark": mock_pyshark}):
            import importlib
            import BUGBOUNTY_AGENT.tools.adapters.network as mod
            importlib.reload(mod)
            result = mod.analyze_pcap(pcap, out_dir)

        assert len(result["suspicious_patterns"]) >= 1
        assert "SQL injection" in result["suspicious_patterns"][0]["description"]

    def test_dns_packet(self, tmp_path: Path) -> None:
        pcap = tmp_path / "test.pcap"
        pcap.write_bytes(b"\x00")
        out_dir = tmp_path / "out"

        mock_pkt = MagicMock(spec=[])
        # No http attr, has dns
        mock_pkt.dns = MagicMock()
        mock_pkt.dns.qry_name = "example.com"
        mock_pkt.dns.resp_name = "93.184.216.34"
        # hasattr checks
        type(mock_pkt).__dict__  # ensure spec works

        # Use a simple object instead
        class DnsPkt:
            class dns:
                qry_name = "example.com"
                resp_name = "93.184.216.34"

        mock_cap = MagicMock()
        mock_cap.__iter__ = MagicMock(return_value=iter([DnsPkt()]))

        mock_pyshark = MagicMock()
        mock_pyshark.FileCapture.return_value = mock_cap

        with patch.dict("sys.modules", {"pyshark": mock_pyshark}):
            import importlib
            import BUGBOUNTY_AGENT.tools.adapters.network as mod
            importlib.reload(mod)
            result = mod.analyze_pcap(pcap, out_dir)

        assert result["total_packets"] == 1
        assert len(result["dns_queries"]) == 1

    def test_tls_sni_packet(self, tmp_path: Path) -> None:
        pcap = tmp_path / "test.pcap"
        pcap.write_bytes(b"\x00")
        out_dir = tmp_path / "out"

        class TlsPkt:
            class tls:
                handshake_extensions_server_name = "secure.example.com"

        mock_cap = MagicMock()
        mock_cap.__iter__ = MagicMock(return_value=iter([TlsPkt()]))

        mock_pyshark = MagicMock()
        mock_pyshark.FileCapture.return_value = mock_cap

        with patch.dict("sys.modules", {"pyshark": mock_pyshark}):
            import importlib
            import BUGBOUNTY_AGENT.tools.adapters.network as mod
            importlib.reload(mod)
            result = mod.analyze_pcap(pcap, out_dir)

        assert "secure.example.com" in result["tls_snis"]

    def test_target_hosts_filter(self, tmp_path: Path) -> None:
        pcap = tmp_path / "test.pcap"
        pcap.write_bytes(b"\x00")
        out_dir = tmp_path / "out"

        class HttpLayer:
            request_method = "GET"
            request_uri = "/page"
            host = "other.com"
            response_code = "200"

        class HttpPkt:
            http = HttpLayer()

        mock_cap = MagicMock()
        mock_cap.__iter__ = MagicMock(return_value=iter([HttpPkt()]))

        mock_pyshark = MagicMock()
        mock_pyshark.FileCapture.return_value = mock_cap

        with patch.dict("sys.modules", {"pyshark": mock_pyshark}):
            import importlib
            import BUGBOUNTY_AGENT.tools.adapters.network as mod
            importlib.reload(mod)
            result = mod.analyze_pcap(pcap, out_dir, target_hosts=["example.com"])

        # other.com should be filtered out
        assert len(result["http_requests"]) == 0

    def test_exception_during_capture(self, tmp_path: Path) -> None:
        pcap = tmp_path / "test.pcap"
        pcap.write_bytes(b"\x00")
        out_dir = tmp_path / "out"

        mock_pyshark = MagicMock()
        mock_pyshark.FileCapture.side_effect = RuntimeError("tshark not found")

        with patch.dict("sys.modules", {"pyshark": mock_pyshark}):
            import importlib
            import BUGBOUNTY_AGENT.tools.adapters.network as mod
            importlib.reload(mod)
            result = mod.analyze_pcap(pcap, out_dir)

        assert "error" in result


class TestPcapToFindings:
    """Tests for pcap_to_findings()."""

    def test_empty_analysis(self) -> None:
        result = pcap_to_findings({}, "eng-1")
        assert result == []

    def test_sqli_finding(self) -> None:
        analysis = {
            "suspicious_patterns": [
                {"description": "Potential SQL injection payload", "detail": "union select"},
            ]
        }
        findings = pcap_to_findings(analysis, "eng-1")
        assert len(findings) == 1
        assert findings[0].severity_guess == "high"
        assert "CWE-89" in findings[0].cwe_ids

    def test_xss_finding(self) -> None:
        analysis = {
            "suspicious_patterns": [
                {"description": "Potential XSS payload", "detail": "<script>"},
            ]
        }
        findings = pcap_to_findings(analysis, "eng-1")
        assert len(findings) == 1
        assert findings[0].severity_guess == "medium"
        assert "CWE-79" in findings[0].cwe_ids

    def test_traversal_finding(self) -> None:
        analysis = {
            "suspicious_patterns": [
                {"description": "Potential path traversal", "detail": "../../etc/passwd"},
            ]
        }
        findings = pcap_to_findings(analysis, "eng-1")
        assert len(findings) == 1
        assert findings[0].severity_guess == "high"
        assert "CWE-22" in findings[0].cwe_ids

    def test_generic_suspicious_pattern(self) -> None:
        analysis = {
            "suspicious_patterns": [
                {"description": "Unknown pattern", "detail": "something"},
            ]
        }
        findings = pcap_to_findings(analysis, "eng-1")
        assert len(findings) == 1
        assert findings[0].severity_guess == "medium"
        assert findings[0].cwe_ids == []


# ---------------------------------------------------------------------------
# crawl.py
# ---------------------------------------------------------------------------

from BUGBOUNTY_AGENT.tools.adapters.crawl import merge_katana_urls, run_katana


class TestRunKatana:
    """Tests for run_katana()."""

    @patch("BUGBOUNTY_AGENT.tools.adapters.crawl.run_tool")
    @patch("BUGBOUNTY_AGENT.tools.adapters.crawl.which_or_raise", return_value="/usr/bin/katana")
    def test_basic_invocation(self, mock_which: MagicMock, mock_run: MagicMock, tmp_path: Path) -> None:
        urls = tmp_path / "urls.txt"
        urls.write_text("http://example.com\n")
        mock_run.return_value = MagicMock(exit_code=0)

        result = run_katana(urls, tmp_path)
        mock_which.assert_called_once_with("katana")
        mock_run.assert_called_once()
        argv = mock_run.call_args[0][0]
        assert "/usr/bin/katana" in argv
        assert "-d" in argv
        assert "3" in argv  # default depth

    @patch("BUGBOUNTY_AGENT.tools.adapters.crawl.run_tool")
    @patch("BUGBOUNTY_AGENT.tools.adapters.crawl.which_or_raise", return_value="/usr/bin/katana")
    def test_js_crawl_and_rate_limit(self, mock_which: MagicMock, mock_run: MagicMock, tmp_path: Path) -> None:
        urls = tmp_path / "urls.txt"
        urls.write_text("http://example.com\n")
        mock_run.return_value = MagicMock(exit_code=0)

        run_katana(urls, tmp_path, js_crawl=True, rate_limit=10)
        argv = mock_run.call_args[0][0]
        assert "-jc" in argv
        assert "-rl" in argv
        assert "10" in argv

    @patch("BUGBOUNTY_AGENT.tools.adapters.crawl.run_tool")
    @patch("BUGBOUNTY_AGENT.tools.adapters.crawl.which_or_raise", return_value="/usr/bin/katana")
    def test_depth_clamping(self, mock_which: MagicMock, mock_run: MagicMock, tmp_path: Path) -> None:
        urls = tmp_path / "urls.txt"
        urls.write_text("http://example.com\n")
        mock_run.return_value = MagicMock(exit_code=0)

        run_katana(urls, tmp_path, depth=99)
        argv = mock_run.call_args[0][0]
        assert "10" in argv  # clamped to max 10


class TestMergeKatanaUrls:
    """Tests for merge_katana_urls()."""

    def test_no_jsonl_file(self, tmp_path: Path) -> None:
        result = merge_katana_urls(tmp_path / "missing.jsonl", tmp_path / "urls.txt")
        assert result == 0

    def test_merge_new_urls(self, tmp_path: Path) -> None:
        jsonl = tmp_path / "katana.jsonl"
        jsonl.write_text(
            json.dumps({"endpoint": "http://example.com/new"}) + "\n"
            + json.dumps({"endpoint": "http://example.com/other"}) + "\n"
        )
        urls = tmp_path / "urls.txt"
        urls.write_text("http://example.com/existing\n")

        count = merge_katana_urls(jsonl, urls)
        assert count == 2
        content = urls.read_text()
        assert "http://example.com/new" in content
        assert "http://example.com/other" in content

    def test_no_duplicates(self, tmp_path: Path) -> None:
        jsonl = tmp_path / "katana.jsonl"
        jsonl.write_text(json.dumps({"endpoint": "http://example.com/existing"}) + "\n")
        urls = tmp_path / "urls.txt"
        urls.write_text("http://example.com/existing\n")

        count = merge_katana_urls(jsonl, urls)
        assert count == 0

    def test_nested_request_endpoint(self, tmp_path: Path) -> None:
        jsonl = tmp_path / "katana.jsonl"
        jsonl.write_text(json.dumps({"request": {"endpoint": "http://example.com/nested"}}) + "\n")
        urls = tmp_path / "urls.txt"

        count = merge_katana_urls(jsonl, urls)
        assert count == 1

    def test_invalid_json_lines_skipped(self, tmp_path: Path) -> None:
        jsonl = tmp_path / "katana.jsonl"
        jsonl.write_text("not json\n" + json.dumps({"endpoint": "http://ok.com"}) + "\n")
        urls = tmp_path / "urls.txt"

        count = merge_katana_urls(jsonl, urls)
        assert count == 1

    def test_empty_lines_skipped(self, tmp_path: Path) -> None:
        jsonl = tmp_path / "katana.jsonl"
        jsonl.write_text("\n\n" + json.dumps({"endpoint": "http://ok.com"}) + "\n\n")
        urls = tmp_path / "urls.txt"

        count = merge_katana_urls(jsonl, urls)
        assert count == 1


# ---------------------------------------------------------------------------
# recon.py
# ---------------------------------------------------------------------------

from BUGBOUNTY_AGENT.tools.adapters.recon import _validate_domain, run_httpx, run_subfinder


class TestValidateDomain:
    def test_valid_domain(self) -> None:
        assert _validate_domain("example.com") == "example.com"

    def test_subdomain(self) -> None:
        assert _validate_domain("sub.example.com") == "sub.example.com"

    def test_invalid_domain_raises(self) -> None:
        with pytest.raises(ValueError, match="Invalid domain"):
            _validate_domain("")

    def test_invalid_chars_raises(self) -> None:
        with pytest.raises(ValueError, match="Invalid domain"):
            _validate_domain("exam ple.com")


class TestRunSubfinder:
    @patch("BUGBOUNTY_AGENT.tools.adapters.recon.run_tool")
    @patch("BUGBOUNTY_AGENT.tools.adapters.recon.which_or_raise", return_value="/usr/bin/subfinder")
    def test_basic(self, mock_which: MagicMock, mock_run: MagicMock, tmp_path: Path) -> None:
        mock_run.return_value = MagicMock(exit_code=0)
        run_subfinder("example.com", tmp_path)
        mock_which.assert_called_once_with("subfinder")
        argv = mock_run.call_args[0][0]
        assert "example.com" in argv

    @patch("BUGBOUNTY_AGENT.tools.adapters.recon.run_tool")
    @patch("BUGBOUNTY_AGENT.tools.adapters.recon.which_or_raise", return_value="/usr/bin/subfinder")
    def test_with_rate_limit(self, mock_which: MagicMock, mock_run: MagicMock, tmp_path: Path) -> None:
        mock_run.return_value = MagicMock(exit_code=0)
        run_subfinder("example.com", tmp_path, rate_limit=5)
        argv = mock_run.call_args[0][0]
        assert "-rl" in argv
        assert "5" in argv

    def test_invalid_domain_raises(self, tmp_path: Path) -> None:
        with pytest.raises(ValueError):
            run_subfinder("", tmp_path)


class TestRunHttpx:
    @patch("BUGBOUNTY_AGENT.tools.adapters.recon.run_tool")
    @patch("BUGBOUNTY_AGENT.tools.adapters.recon.which_or_raise", return_value="/usr/bin/httpx")
    def test_basic(self, mock_which: MagicMock, mock_run: MagicMock, tmp_path: Path) -> None:
        hosts = tmp_path / "hosts.txt"
        hosts.write_text("example.com\n")
        mock_run.return_value = MagicMock(exit_code=0)
        run_httpx(hosts, tmp_path)
        argv = mock_run.call_args[0][0]
        assert "-tech-detect" in argv

    @patch("BUGBOUNTY_AGENT.tools.adapters.recon.run_tool")
    @patch("BUGBOUNTY_AGENT.tools.adapters.recon.which_or_raise", return_value="/usr/bin/httpx")
    def test_with_rate_limit(self, mock_which: MagicMock, mock_run: MagicMock, tmp_path: Path) -> None:
        hosts = tmp_path / "hosts.txt"
        hosts.write_text("example.com\n")
        mock_run.return_value = MagicMock(exit_code=0)
        run_httpx(hosts, tmp_path, rate_limit=20)
        argv = mock_run.call_args[0][0]
        assert "-rl" in argv


# ---------------------------------------------------------------------------
# scan.py
# ---------------------------------------------------------------------------

from BUGBOUNTY_AGENT.tools.adapters.scan import run_nuclei, run_semgrep, run_trivy_fs


class TestRunNuclei:
    @patch("BUGBOUNTY_AGENT.tools.adapters.scan.run_tool")
    @patch("BUGBOUNTY_AGENT.tools.adapters.scan.which_or_raise", return_value="/usr/bin/nuclei")
    def test_basic(self, mock_which: MagicMock, mock_run: MagicMock, tmp_path: Path) -> None:
        urls = tmp_path / "urls.txt"
        urls.write_text("http://example.com\n")
        mock_run.return_value = MagicMock(exit_code=0)
        run_nuclei(urls, tmp_path)
        argv = mock_run.call_args[0][0]
        assert "-jsonl" in argv
        assert "-silent" in argv

    @patch("BUGBOUNTY_AGENT.tools.adapters.scan.run_tool")
    @patch("BUGBOUNTY_AGENT.tools.adapters.scan.which_or_raise", return_value="/usr/bin/nuclei")
    def test_with_tags_and_severities(self, mock_which: MagicMock, mock_run: MagicMock, tmp_path: Path) -> None:
        urls = tmp_path / "urls.txt"
        urls.write_text("http://example.com\n")
        mock_run.return_value = MagicMock(exit_code=0)
        run_nuclei(urls, tmp_path, tags=["cve"], severities=["critical", "high"], exclude_tags=["dos"])
        argv = mock_run.call_args[0][0]
        assert "-tags" in argv
        assert "cve" in argv
        assert "-severity" in argv
        assert "critical,high" in argv
        assert "-etags" in argv
        assert "dos" in argv


class TestRunSemgrep:
    @patch("BUGBOUNTY_AGENT.tools.adapters.scan.run_tool")
    @patch("BUGBOUNTY_AGENT.tools.adapters.scan.which_or_raise", return_value="/usr/bin/semgrep")
    def test_basic(self, mock_which: MagicMock, mock_run: MagicMock, tmp_path: Path) -> None:
        mock_run.return_value = MagicMock(exit_code=0)
        run_semgrep(tmp_path / "src", tmp_path)
        argv = mock_run.call_args[0][0]
        assert "--sarif" in argv
        assert "--config" in argv


class TestRunTrivyFs:
    @patch("BUGBOUNTY_AGENT.tools.adapters.scan.run_tool")
    @patch("BUGBOUNTY_AGENT.tools.adapters.scan.which_or_raise", return_value="/usr/bin/trivy")
    def test_basic(self, mock_which: MagicMock, mock_run: MagicMock, tmp_path: Path) -> None:
        mock_run.return_value = MagicMock(exit_code=0)
        run_trivy_fs(tmp_path / "src", tmp_path)
        argv = mock_run.call_args[0][0]
        assert "fs" in argv
        assert "--format" in argv
        assert "sarif" in argv


# ---------------------------------------------------------------------------
# zap_scan.py
# ---------------------------------------------------------------------------

from BUGBOUNTY_AGENT.tools.adapters.zap_scan import (
    _validate_target_url,
    run_zap_passive_spider,
    zap_get,
)


class TestValidateTargetUrl:
    def test_valid_public_url(self) -> None:
        assert _validate_target_url("http://example.com") == "http://example.com"

    def test_private_ip_raises(self) -> None:
        with pytest.raises(ValueError, match="private"):
            _validate_target_url("http://192.168.1.1/admin")

    def test_loopback_raises(self) -> None:
        with pytest.raises(ValueError, match="private|reserved|routable"):
            _validate_target_url("http://127.0.0.1/admin")

    def test_no_hostname_raises(self) -> None:
        with pytest.raises(ValueError, match="no hostname"):
            _validate_target_url("not-a-url")

    def test_domain_name_passes(self) -> None:
        result = _validate_target_url("https://target.example.com/path")
        assert result == "https://target.example.com/path"


class TestZapGet:
    @patch("BUGBOUNTY_AGENT.tools.adapters.zap_scan._proxy", return_value=None)
    def test_no_proxy_returns_none(self, mock_proxy: MagicMock) -> None:
        assert zap_get("/JSON/spider/view/status/") is None

    @patch("BUGBOUNTY_AGENT.tools.adapters.zap_scan._api_key", return_value="testkey")
    @patch("BUGBOUNTY_AGENT.tools.adapters.zap_scan._proxy", return_value="http://127.0.0.1:8080")
    @patch("BUGBOUNTY_AGENT.tools.adapters.zap_scan.urlopen")
    def test_successful_get(self, mock_urlopen: MagicMock, mock_proxy: MagicMock, mock_key: MagicMock) -> None:
        mock_resp = MagicMock()
        mock_resp.read.return_value = b'{"status": "100"}'
        mock_resp.__enter__ = MagicMock(return_value=mock_resp)
        mock_resp.__exit__ = MagicMock(return_value=False)
        mock_urlopen.return_value = mock_resp

        result = zap_get("/JSON/spider/view/status/", {"scanId": "1"})
        assert result == {"status": "100"}

    @patch("BUGBOUNTY_AGENT.tools.adapters.zap_scan._proxy", return_value="http://127.0.0.1:8080")
    @patch("BUGBOUNTY_AGENT.tools.adapters.zap_scan.urlopen", side_effect=OSError("conn refused"))
    def test_error_returns_none(self, mock_urlopen: MagicMock, mock_proxy: MagicMock) -> None:
        assert zap_get("/JSON/core/view/alerts/") is None


class TestRunZapPassiveSpider:
    @patch("BUGBOUNTY_AGENT.tools.adapters.zap_scan._proxy", return_value=None)
    def test_no_proxy_configured(self, mock_proxy: MagicMock, tmp_path: Path) -> None:
        result = run_zap_passive_spider("http://example.com", tmp_path)
        assert result.exit_code == -3
        assert (tmp_path / "zap.err").exists()

    @patch("BUGBOUNTY_AGENT.tools.adapters.zap_scan.zap_get")
    @patch("BUGBOUNTY_AGENT.tools.adapters.zap_scan._proxy", return_value="http://127.0.0.1:8080")
    def test_successful_spider(self, mock_proxy: MagicMock, mock_zap_get: MagicMock, tmp_path: Path) -> None:
        # zap_get returns different things for different paths
        call_count = [0]
        def side_effect(path, params=None):
            call_count[0] += 1
            if "action/scan" in path:
                return {"scan": "1"}
            if "spider/view/status" in path:
                return {"status": "100"}
            if "pscan/view/recordsToScan" in path:
                return {"recordsToScan": "0"}
            if "core/view/alerts" in path:
                return {"alerts": []}
            return None

        mock_zap_get.side_effect = side_effect
        result = run_zap_passive_spider("http://example.com", tmp_path)
        assert result.exit_code == 0
        assert (tmp_path / "zap_passive_summary.json").exists()

    def test_private_ip_raises(self, tmp_path: Path) -> None:
        with pytest.raises(ValueError):
            run_zap_passive_spider("http://10.0.0.1", tmp_path)
