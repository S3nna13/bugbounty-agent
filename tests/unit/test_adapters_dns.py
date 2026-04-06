"""Tests for dnsx adapter and dnsx parser."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from BUGBOUNTY_AGENT.tools.adapters.dns import run_dnsx
from BUGBOUNTY_AGENT.orchestrator.parsers import parse_dnsx_jsonl


@patch("BUGBOUNTY_AGENT.tools.adapters.dns.which_or_raise", return_value="/usr/local/bin/dnsx")
@patch("BUGBOUNTY_AGENT.tools.adapters.dns.run_tool")
def test_run_dnsx_default_args(mock_run, mock_which, tmp_path: Path) -> None:
    hosts = tmp_path / "hosts.txt"
    hosts.write_text("example.com\n")
    mock_run.return_value = MagicMock(exit_code=0, argv=["/usr/local/bin/dnsx"])

    run_dnsx(hosts, tmp_path)

    call_argv = mock_run.call_args[0][0]
    assert "/usr/local/bin/dnsx" in call_argv
    assert "-l" in call_argv
    assert "-json" in call_argv
    assert "-o" in call_argv


@patch("BUGBOUNTY_AGENT.tools.adapters.dns.which_or_raise", return_value="/usr/local/bin/dnsx")
@patch("BUGBOUNTY_AGENT.tools.adapters.dns.run_tool")
def test_run_dnsx_with_rate_limit(mock_run, mock_which, tmp_path: Path) -> None:
    hosts = tmp_path / "hosts.txt"
    hosts.write_text("example.com\n")
    mock_run.return_value = MagicMock(exit_code=0, argv=[])

    run_dnsx(hosts, tmp_path, rate_limit=50)

    call_argv = mock_run.call_args[0][0]
    assert "-rl" in call_argv
    assert "50" in call_argv


@patch("BUGBOUNTY_AGENT.tools.adapters.dns.which_or_raise", side_effect=FileNotFoundError("dnsx not found"))
def test_run_dnsx_missing_binary(mock_which, tmp_path: Path) -> None:
    hosts = tmp_path / "hosts.txt"
    hosts.write_text("example.com\n")
    with pytest.raises(FileNotFoundError):
        run_dnsx(hosts, tmp_path)


def test_parse_dnsx_jsonl_empty_file(tmp_path: Path) -> None:
    assert parse_dnsx_jsonl(tmp_path / "missing.jsonl", "eng-1") == []


def test_parse_dnsx_jsonl_no_dangling(tmp_path: Path) -> None:
    jsonl = tmp_path / "dnsx.jsonl"
    jsonl.write_text(
        json.dumps({"host": "www.example.com", "a": ["1.2.3.4"], "cname": []}) + "\n",
        encoding="utf-8",
    )
    findings = parse_dnsx_jsonl(jsonl, "eng-1")
    assert findings == []


def test_parse_dnsx_jsonl_detects_takeover(tmp_path: Path) -> None:
    jsonl = tmp_path / "dnsx.jsonl"
    # CNAME pointing to GitHub Pages (dangling)
    jsonl.write_text(
        json.dumps({
            "host": "blog.example.com",
            "cname": ["someuser.github.io."],
        }) + "\n",
        encoding="utf-8",
    )
    findings = parse_dnsx_jsonl(jsonl, "eng-1")
    assert len(findings) == 1
    assert findings[0].severity_guess == "high"
    assert "CWE-284" in findings[0].cwe_ids
    assert "Subdomain Takeover" in findings[0].title


def test_parse_dnsx_jsonl_multiple_cnames(tmp_path: Path) -> None:
    jsonl = tmp_path / "dnsx.jsonl"
    jsonl.write_text(
        json.dumps({"host": "app.example.com", "cname": ["app.herokuapp.com."]}) + "\n" +
        json.dumps({"host": "blog.example.com", "cname": ["other.github.io."]}) + "\n",
        encoding="utf-8",
    )
    findings = parse_dnsx_jsonl(jsonl, "eng-1")
    assert len(findings) == 2
