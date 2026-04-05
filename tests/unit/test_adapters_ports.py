"""Tests for naabu port scanner adapter and parser."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from BUGBOUNTY_AGENT.tools.adapters.ports import run_naabu
from BUGBOUNTY_AGENT.orchestrator.parsers import parse_naabu_jsonl


@patch("BUGBOUNTY_AGENT.tools.adapters.ports.which_or_raise", return_value="/usr/local/bin/naabu")
@patch("BUGBOUNTY_AGENT.tools.adapters.ports.run_tool")
def test_run_naabu_top_ports(mock_run, mock_which, tmp_path: Path) -> None:
    hosts = tmp_path / "hosts.txt"
    hosts.write_text("example.com\n")
    mock_run.return_value = MagicMock(exit_code=0, argv=["/usr/local/bin/naabu"])

    run_naabu(hosts, tmp_path, ports="top-100")

    call_argv = mock_run.call_args[0][0]
    assert "-top-ports" in call_argv
    assert "100" in call_argv


@patch("BUGBOUNTY_AGENT.tools.adapters.ports.which_or_raise", return_value="/usr/local/bin/naabu")
@patch("BUGBOUNTY_AGENT.tools.adapters.ports.run_tool")
def test_run_naabu_explicit_ports(mock_run, mock_which, tmp_path: Path) -> None:
    hosts = tmp_path / "hosts.txt"
    hosts.write_text("example.com\n")
    mock_run.return_value = MagicMock(exit_code=0, argv=[])

    run_naabu(hosts, tmp_path, ports="80,443,8080")

    call_argv = mock_run.call_args[0][0]
    assert "-p" in call_argv
    assert "80,443,8080" in call_argv


@patch("BUGBOUNTY_AGENT.tools.adapters.ports.which_or_raise", side_effect=FileNotFoundError("naabu not found"))
def test_run_naabu_missing_binary(mock_which, tmp_path: Path) -> None:
    hosts = tmp_path / "hosts.txt"
    hosts.write_text("example.com\n")
    with pytest.raises(FileNotFoundError):
        run_naabu(hosts, tmp_path)


@patch("BUGBOUNTY_AGENT.tools.adapters.ports.which_or_raise", return_value="/usr/local/bin/naabu")
@patch("BUGBOUNTY_AGENT.tools.adapters.ports.run_tool")
def test_run_naabu_rate_limit(mock_run, mock_which, tmp_path: Path) -> None:
    hosts = tmp_path / "hosts.txt"
    hosts.write_text("example.com\n")
    mock_run.return_value = MagicMock(exit_code=0, argv=[])

    run_naabu(hosts, tmp_path, rate_limit=100)

    call_argv = mock_run.call_args[0][0]
    assert "-rate" in call_argv
    assert "100" in call_argv


def test_parse_naabu_jsonl_empty(tmp_path: Path) -> None:
    assert parse_naabu_jsonl(tmp_path / "missing.jsonl", "eng-1") == []


def test_parse_naabu_jsonl_common_ports_skipped(tmp_path: Path) -> None:
    """Port 80 and 443 should not produce findings."""
    jsonl = tmp_path / "naabu.jsonl"
    jsonl.write_text(
        json.dumps({"host": "example.com", "port": 80, "protocol": "tcp"}) + "\n" +
        json.dumps({"host": "example.com", "port": 443, "protocol": "tcp"}) + "\n",
        encoding="utf-8",
    )
    findings = parse_naabu_jsonl(jsonl, "eng-1")
    assert findings == []


def test_parse_naabu_jsonl_high_risk_port(tmp_path: Path) -> None:
    """Port 3306 (MySQL) should produce a low-severity finding."""
    jsonl = tmp_path / "naabu.jsonl"
    jsonl.write_text(
        json.dumps({"host": "db.example.com", "port": 3306, "protocol": "tcp"}) + "\n",
        encoding="utf-8",
    )
    findings = parse_naabu_jsonl(jsonl, "eng-1")
    assert len(findings) == 1
    assert findings[0].severity_guess == "low"
    assert "3306" in findings[0].title


def test_parse_naabu_jsonl_unusual_port(tmp_path: Path) -> None:
    """Non-common, non-high-risk port should produce an info finding."""
    jsonl = tmp_path / "naabu.jsonl"
    jsonl.write_text(
        json.dumps({"host": "example.com", "port": 9999, "protocol": "tcp"}) + "\n",
        encoding="utf-8",
    )
    findings = parse_naabu_jsonl(jsonl, "eng-1")
    assert len(findings) == 1
    assert findings[0].severity_guess == "info"
