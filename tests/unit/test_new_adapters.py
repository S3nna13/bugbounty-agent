"""Tests for Tier 1 adapters: interactsh, feroxbuster, schemathesis, vulnhuntr, uncover."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
import yaml

# ---------------------------------------------------------------------------
# interactsh
# ---------------------------------------------------------------------------

from BUGBOUNTY_AGENT.tools.adapters.interactsh import poll_interactions, start_interactsh


class TestStartInteractsh:
    @patch("BUGBOUNTY_AGENT.tools.adapters.interactsh.run_tool")
    @patch("BUGBOUNTY_AGENT.tools.adapters.interactsh.which_or_raise", return_value="/usr/bin/interactsh-client")
    def test_basic_invocation(self, mock_which: MagicMock, mock_run: MagicMock, tmp_path: Path) -> None:
        mock_run.return_value = MagicMock(exit_code=0)
        # Write a fake stdout with an OOB URL
        def side_effect(argv, *, cwd, timeout_sec, stdout_path, stderr_path):
            stdout_path.write_text("abc123.oast.fun\n")
            return MagicMock(exit_code=0)
        mock_run.side_effect = side_effect

        result, oob_url = start_interactsh(tmp_path)
        mock_which.assert_called_once_with("interactsh-client")
        assert oob_url == "abc123.oast.fun"

    @patch("BUGBOUNTY_AGENT.tools.adapters.interactsh.run_tool")
    @patch("BUGBOUNTY_AGENT.tools.adapters.interactsh.which_or_raise", return_value="/usr/bin/interactsh-client")
    def test_argv_construction(self, mock_which: MagicMock, mock_run: MagicMock, tmp_path: Path) -> None:
        mock_run.return_value = MagicMock(exit_code=0)
        start_interactsh(tmp_path, server="https://oast.fun", timeout=60)
        argv = mock_run.call_args[0][0]
        assert "/usr/bin/interactsh-client" in argv
        assert "-server" in argv
        assert "https://oast.fun" in argv
        assert "-json" in argv
        assert "-o" in argv

    @patch("BUGBOUNTY_AGENT.tools.adapters.interactsh.run_tool")
    @patch("BUGBOUNTY_AGENT.tools.adapters.interactsh.which_or_raise", return_value="/usr/bin/interactsh-client")
    def test_no_oob_url_extracted(self, mock_which: MagicMock, mock_run: MagicMock, tmp_path: Path) -> None:
        mock_run.return_value = MagicMock(exit_code=0)
        result, oob_url = start_interactsh(tmp_path)
        assert oob_url == ""

    def test_invalid_server_url_raises(self, tmp_path: Path) -> None:
        with pytest.raises(ValueError):
            start_interactsh(tmp_path, server="ftp://bad.server")


class TestPollInteractions:
    def test_missing_file(self, tmp_path: Path) -> None:
        result = poll_interactions(tmp_path / "nonexistent.json")
        assert result == []

    def test_valid_interactions(self, tmp_path: Path) -> None:
        interactions_file = tmp_path / "interactions.json"
        interactions_file.write_text(
            json.dumps({"protocol": "dns", "unique-id": "abc123"}) + "\n"
            + json.dumps({"protocol": "http", "unique-id": "def456"}) + "\n"
        )
        records = poll_interactions(interactions_file)
        assert len(records) == 2
        assert records[0]["protocol"] == "dns"
        assert records[1]["unique-id"] == "def456"

    def test_malformed_lines_skipped(self, tmp_path: Path) -> None:
        interactions_file = tmp_path / "interactions.json"
        interactions_file.write_text(
            "not valid json\n"
            + json.dumps({"protocol": "http"}) + "\n"
            + "\n"
        )
        records = poll_interactions(interactions_file)
        assert len(records) == 1

    def test_empty_file(self, tmp_path: Path) -> None:
        interactions_file = tmp_path / "interactions.json"
        interactions_file.write_text("")
        assert poll_interactions(interactions_file) == []


# ---------------------------------------------------------------------------
# feroxbuster
# ---------------------------------------------------------------------------

from BUGBOUNTY_AGENT.tools.adapters.feroxbuster import run_feroxbuster


class TestRunFeroxbuster:
    @patch("BUGBOUNTY_AGENT.tools.adapters.feroxbuster.run_tool")
    @patch("BUGBOUNTY_AGENT.tools.adapters.feroxbuster.which_or_raise", return_value="/usr/bin/feroxbuster")
    def test_basic_invocation(self, mock_which: MagicMock, mock_run: MagicMock, tmp_path: Path) -> None:
        mock_run.return_value = MagicMock(exit_code=0)
        run_feroxbuster("https://example.com", tmp_path)
        mock_which.assert_called_once_with("feroxbuster")
        argv = mock_run.call_args[0][0]
        assert "/usr/bin/feroxbuster" in argv
        assert "-u" in argv
        assert "https://example.com" in argv
        assert "--json" in argv

    @patch("BUGBOUNTY_AGENT.tools.adapters.feroxbuster.run_tool")
    @patch("BUGBOUNTY_AGENT.tools.adapters.feroxbuster.which_or_raise", return_value="/usr/bin/feroxbuster")
    def test_rate_limit_and_threads(self, mock_which: MagicMock, mock_run: MagicMock, tmp_path: Path) -> None:
        mock_run.return_value = MagicMock(exit_code=0)
        run_feroxbuster("https://example.com", tmp_path, rate_limit=20, threads=5)
        argv = mock_run.call_args[0][0]
        assert "--rate-limit" in argv
        assert "20" in argv
        assert "-t" in argv
        assert "5" in argv

    @patch("BUGBOUNTY_AGENT.tools.adapters.feroxbuster.run_tool")
    @patch("BUGBOUNTY_AGENT.tools.adapters.feroxbuster.which_or_raise", return_value="/usr/bin/feroxbuster")
    def test_wordlist_option(self, mock_which: MagicMock, mock_run: MagicMock, tmp_path: Path) -> None:
        mock_run.return_value = MagicMock(exit_code=0)
        run_feroxbuster("https://example.com", tmp_path, wordlist="/usr/share/wordlists/common.txt")
        argv = mock_run.call_args[0][0]
        assert "-w" in argv
        assert "/usr/share/wordlists/common.txt" in argv

    def test_invalid_url_raises(self, tmp_path: Path) -> None:
        with pytest.raises(ValueError):
            run_feroxbuster("ftp://example.com", tmp_path)

    def test_private_ip_raises(self, tmp_path: Path) -> None:
        with pytest.raises(ValueError, match="private"):
            run_feroxbuster("http://192.168.1.1", tmp_path)


# ---------------------------------------------------------------------------
# schemathesis
# ---------------------------------------------------------------------------

from BUGBOUNTY_AGENT.tools.adapters.schemathesis import parse_schemathesis_cassette, run_schemathesis


class TestRunSchemathesis:
    @patch("BUGBOUNTY_AGENT.tools.adapters.schemathesis.run_tool")
    @patch("BUGBOUNTY_AGENT.tools.adapters.schemathesis.which_or_raise", return_value="/usr/bin/schemathesis")
    def test_basic_invocation(self, mock_which: MagicMock, mock_run: MagicMock, tmp_path: Path) -> None:
        mock_run.return_value = MagicMock(exit_code=0)
        run_schemathesis("https://api.example.com/openapi.json", tmp_path)
        mock_which.assert_called_once_with("schemathesis")
        argv = mock_run.call_args[0][0]
        assert "run" in argv
        assert "https://api.example.com/openapi.json" in argv
        assert "--cassette-path" in argv
        assert "--hypothesis-max-examples" in argv
        assert "50" in argv

    @patch("BUGBOUNTY_AGENT.tools.adapters.schemathesis.run_tool")
    @patch("BUGBOUNTY_AGENT.tools.adapters.schemathesis.which_or_raise", return_value="/usr/bin/schemathesis")
    def test_base_url_option(self, mock_which: MagicMock, mock_run: MagicMock, tmp_path: Path) -> None:
        mock_run.return_value = MagicMock(exit_code=0)
        run_schemathesis(
            "https://api.example.com/openapi.json",
            tmp_path,
            base_url="https://staging.example.com",
        )
        argv = mock_run.call_args[0][0]
        assert "--base-url" in argv
        assert "https://staging.example.com" in argv

    @patch("BUGBOUNTY_AGENT.tools.adapters.schemathesis.run_tool")
    @patch("BUGBOUNTY_AGENT.tools.adapters.schemathesis.which_or_raise", return_value="/usr/bin/schemathesis")
    def test_max_examples_wiring(self, mock_which: MagicMock, mock_run: MagicMock, tmp_path: Path) -> None:
        mock_run.return_value = MagicMock(exit_code=0)
        run_schemathesis("https://api.example.com/openapi.json", tmp_path, max_examples=100)
        argv = mock_run.call_args[0][0]
        assert "100" in argv

    def test_invalid_schema_url_raises(self, tmp_path: Path) -> None:
        with pytest.raises(ValueError):
            run_schemathesis("ftp://bad.schema", tmp_path)

    def test_invalid_base_url_raises(self, tmp_path: Path) -> None:
        with pytest.raises(ValueError):
            run_schemathesis("https://api.example.com/spec", tmp_path, base_url="ftp://bad")


class TestParseSchemathesisCassette:
    def test_missing_file(self, tmp_path: Path) -> None:
        findings = parse_schemathesis_cassette(tmp_path / "missing.yaml", "eng-1")
        assert findings == []

    def test_500_response_creates_finding(self, tmp_path: Path) -> None:
        cassette = tmp_path / "cassette.yaml"
        data = {
            "interactions": [
                {
                    "request": {"method": "POST", "uri": "/api/users"},
                    "response": {"status": {"code": 500, "message": "Internal Server Error"}},
                },
            ]
        }
        cassette.write_text(yaml.dump(data))
        findings = parse_schemathesis_cassette(cassette, "eng-1")
        assert len(findings) == 1
        assert findings[0].severity_guess == "high"
        assert "CWE-755" in findings[0].cwe_ids
        assert "500" in findings[0].title

    def test_400_response_creates_finding(self, tmp_path: Path) -> None:
        cassette = tmp_path / "cassette.yaml"
        data = {
            "interactions": [
                {
                    "request": {"method": "GET", "uri": "/api/search"},
                    "response": {"status": {"code": 400, "message": "Bad Request"}},
                },
            ]
        }
        cassette.write_text(yaml.dump(data))
        findings = parse_schemathesis_cassette(cassette, "eng-1")
        assert len(findings) == 1
        assert findings[0].severity_guess == "medium"
        assert "CWE-20" in findings[0].cwe_ids

    def test_200_response_no_finding(self, tmp_path: Path) -> None:
        cassette = tmp_path / "cassette.yaml"
        data = {
            "interactions": [
                {
                    "request": {"method": "GET", "uri": "/api/ok"},
                    "response": {"status": {"code": 200, "message": "OK"}},
                },
            ]
        }
        cassette.write_text(yaml.dump(data))
        findings = parse_schemathesis_cassette(cassette, "eng-1")
        assert findings == []

    def test_deduplicates_same_status_uri(self, tmp_path: Path) -> None:
        cassette = tmp_path / "cassette.yaml"
        interaction = {
            "request": {"method": "POST", "uri": "/api/users"},
            "response": {"status": {"code": 500, "message": "ISE"}},
        }
        data = {"interactions": [interaction, interaction, interaction]}
        cassette.write_text(yaml.dump(data))
        findings = parse_schemathesis_cassette(cassette, "eng-1")
        assert len(findings) == 1

    def test_invalid_yaml(self, tmp_path: Path) -> None:
        cassette = tmp_path / "cassette.yaml"
        cassette.write_text(": : : invalid yaml [[[")
        findings = parse_schemathesis_cassette(cassette, "eng-1")
        assert findings == []

    def test_empty_interactions(self, tmp_path: Path) -> None:
        cassette = tmp_path / "cassette.yaml"
        cassette.write_text(yaml.dump({"interactions": []}))
        findings = parse_schemathesis_cassette(cassette, "eng-1")
        assert findings == []


# ---------------------------------------------------------------------------
# vulnhuntr
# ---------------------------------------------------------------------------

from BUGBOUNTY_AGENT.tools.adapters.vulnhuntr import run_vulnhuntr


class TestRunVulnhuntr:
    @patch("BUGBOUNTY_AGENT.tools.adapters.vulnhuntr.run_tool")
    @patch("BUGBOUNTY_AGENT.tools.adapters.vulnhuntr.which_or_raise", return_value="/usr/bin/vulnhuntr")
    def test_basic_invocation(self, mock_which: MagicMock, mock_run: MagicMock, tmp_path: Path) -> None:
        repo = tmp_path / "repo"
        repo.mkdir()
        mock_run.return_value = MagicMock(exit_code=0)
        run_vulnhuntr(repo, tmp_path)
        mock_which.assert_called_once_with("vulnhuntr")
        argv = mock_run.call_args[0][0]
        assert "-r" in argv
        assert str(repo) in argv
        assert "-l" in argv
        assert "claude" in argv

    @patch("BUGBOUNTY_AGENT.tools.adapters.vulnhuntr.run_tool")
    @patch("BUGBOUNTY_AGENT.tools.adapters.vulnhuntr.which_or_raise", return_value="/usr/bin/vulnhuntr")
    def test_custom_llm(self, mock_which: MagicMock, mock_run: MagicMock, tmp_path: Path) -> None:
        repo = tmp_path / "repo"
        repo.mkdir()
        mock_run.return_value = MagicMock(exit_code=0)
        run_vulnhuntr(repo, tmp_path, llm="gpt")
        argv = mock_run.call_args[0][0]
        assert "gpt" in argv

    def test_nonexistent_repo_raises(self, tmp_path: Path) -> None:
        with pytest.raises(ValueError, match="does not exist"):
            run_vulnhuntr(tmp_path / "missing", tmp_path)

    def test_invalid_llm_raises(self, tmp_path: Path) -> None:
        repo = tmp_path / "repo"
        repo.mkdir()
        with pytest.raises(ValueError, match="Unsupported LLM"):
            run_vulnhuntr(repo, tmp_path, llm="invalid-llm")


# ---------------------------------------------------------------------------
# uncover
# ---------------------------------------------------------------------------

from BUGBOUNTY_AGENT.tools.adapters.uncover import run_uncover


class TestRunUncover:
    @patch("BUGBOUNTY_AGENT.tools.adapters.uncover.run_tool")
    @patch("BUGBOUNTY_AGENT.tools.adapters.uncover.which_or_raise", return_value="/usr/bin/uncover")
    def test_basic_invocation(self, mock_which: MagicMock, mock_run: MagicMock, tmp_path: Path) -> None:
        mock_run.return_value = MagicMock(exit_code=0)
        run_uncover("ssl.cert.subject.cn:example.com", tmp_path)
        mock_which.assert_called_once_with("uncover")
        argv = mock_run.call_args[0][0]
        assert "-q" in argv
        assert "ssl.cert.subject.cn:example.com" in argv
        assert "-e" in argv
        assert "shodan,censys" in argv
        assert "-json" in argv
        assert "-o" in argv

    @patch("BUGBOUNTY_AGENT.tools.adapters.uncover.run_tool")
    @patch("BUGBOUNTY_AGENT.tools.adapters.uncover.which_or_raise", return_value="/usr/bin/uncover")
    def test_custom_engines(self, mock_which: MagicMock, mock_run: MagicMock, tmp_path: Path) -> None:
        mock_run.return_value = MagicMock(exit_code=0)
        run_uncover("example.com", tmp_path, engines=["fofa", "shodan"])
        argv = mock_run.call_args[0][0]
        assert "fofa,shodan" in argv

    def test_empty_query_raises(self, tmp_path: Path) -> None:
        with pytest.raises(ValueError, match="must not be empty"):
            run_uncover("", tmp_path)

    def test_whitespace_query_raises(self, tmp_path: Path) -> None:
        with pytest.raises(ValueError, match="must not be empty"):
            run_uncover("   ", tmp_path)

    def test_unsupported_engine_raises(self, tmp_path: Path) -> None:
        with pytest.raises(ValueError, match="Unsupported engine"):
            run_uncover("example.com", tmp_path, engines=["badengine"])
