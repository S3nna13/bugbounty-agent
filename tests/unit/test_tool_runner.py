"""Tests for tools/runner.py — run_tool, which_or_raise, RunResult."""
from __future__ import annotations

import subprocess
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from BUGBOUNTY_AGENT.tools.runner import (
    TOOL_BINARY_ALLOWLIST,
    RunResult,
    run_tool,
    which_or_raise,
)


class TestWhichOrRaise:
    @patch("shutil.which", return_value="/usr/bin/nuclei")
    def test_found(self, mock_which: MagicMock) -> None:
        assert which_or_raise("nuclei") == "/usr/bin/nuclei"

    @patch("shutil.which", return_value=None)
    def test_not_found_raises(self, mock_which: MagicMock) -> None:
        with pytest.raises(FileNotFoundError, match="not found on PATH"):
            which_or_raise("nuclei")


class TestRunResult:
    def test_dataclass_fields(self) -> None:
        r = RunResult(exit_code=0, stdout_path="/a", stderr_path="/b", duration_ms=100, argv=["x"])
        assert r.exit_code == 0
        assert r.stdout_path == "/a"
        assert r.stderr_path == "/b"
        assert r.duration_ms == 100
        assert r.argv == ["x"]


class TestRunTool:
    def test_binary_not_in_allowlist_raises(self, tmp_path: Path) -> None:
        with pytest.raises(ValueError, match="not in the tool allowlist"):
            run_tool(
                ["/usr/bin/rm", "-rf", "/"],
                stdout_path=tmp_path / "out",
                stderr_path=tmp_path / "err",
            )

    @patch("BUGBOUNTY_AGENT.tools.runner.subprocess.Popen")
    def test_successful_run(self, mock_popen: MagicMock, tmp_path: Path) -> None:
        mock_proc = MagicMock()
        mock_proc.wait.return_value = None
        mock_proc.returncode = 0
        mock_popen.return_value = mock_proc

        result = run_tool(
            ["/usr/bin/subfinder", "-d", "example.com"],
            cwd=tmp_path,
            stdout_path=tmp_path / "out.txt",
            stderr_path=tmp_path / "err.txt",
            timeout_sec=10.0,
        )

        assert result.exit_code == 0
        assert result.duration_ms >= 0
        assert result.argv == ["/usr/bin/subfinder", "-d", "example.com"]

    @patch("BUGBOUNTY_AGENT.tools.runner.subprocess.Popen")
    def test_timeout_returns_neg1(self, mock_popen: MagicMock, tmp_path: Path) -> None:
        mock_proc = MagicMock()
        # First wait() call raises TimeoutExpired; second wait() (after kill) returns
        mock_proc.wait.side_effect = [
            subprocess.TimeoutExpired(cmd=["x"], timeout=1),
            None,
        ]
        mock_proc.returncode = -9
        mock_popen.return_value = mock_proc

        result = run_tool(
            ["/usr/bin/nuclei", "-l", "urls.txt"],
            stdout_path=tmp_path / "out.txt",
            stderr_path=tmp_path / "err.txt",
            timeout_sec=1.0,
        )

        assert result.exit_code == -1
        mock_proc.kill.assert_called_once()

    @patch("BUGBOUNTY_AGENT.tools.runner.subprocess.Popen", side_effect=OSError("popen failed"))
    def test_popen_exception_returns_neg2(self, mock_popen: MagicMock, tmp_path: Path) -> None:
        # Need the files to be openable; the exception occurs at Popen
        # Actually the open() for stdout_path happens first, then Popen
        # Let's mock open to also fail
        result = run_tool(
            ["/usr/bin/httpx", "-l", "hosts.txt"],
            stdout_path=tmp_path / "out.txt",
            stderr_path=tmp_path / "err.txt",
        )
        assert result.exit_code == -2

    def test_creates_parent_dirs(self, tmp_path: Path) -> None:
        nested_out = tmp_path / "deep" / "out.txt"
        nested_err = tmp_path / "deep" / "err.txt"

        with patch("BUGBOUNTY_AGENT.tools.runner.subprocess.Popen") as mock_popen:
            mock_proc = MagicMock()
            mock_proc.wait.return_value = None
            mock_proc.returncode = 0
            mock_popen.return_value = mock_proc

            run_tool(
                ["/usr/bin/nuclei", "-l", "target"],
                stdout_path=nested_out,
                stderr_path=nested_err,
            )

        assert nested_out.parent.exists()

    @patch("BUGBOUNTY_AGENT.tools.runner.subprocess.Popen")
    def test_env_merging(self, mock_popen: MagicMock, tmp_path: Path) -> None:
        mock_proc = MagicMock()
        mock_proc.wait.return_value = None
        mock_proc.returncode = 0
        mock_popen.return_value = mock_proc

        run_tool(
            ["/usr/bin/dnsx", "-l", "domains.txt"],
            stdout_path=tmp_path / "out.txt",
            stderr_path=tmp_path / "err.txt",
            env={"CUSTOM": "val"},
        )

        # The env kwarg passed to Popen should include CUSTOM
        call_kwargs = mock_popen.call_args[1]
        assert "CUSTOM" in call_kwargs["env"]


class TestToolBinaryAllowlist:
    def test_known_tools_in_allowlist(self) -> None:
        for tool in ["subfinder", "httpx", "nuclei", "semgrep", "katana", "trivy"]:
            assert tool in TOOL_BINARY_ALLOWLIST

    def test_dangerous_tools_not_in_allowlist(self) -> None:
        for tool in ["rm", "dd", "curl", "wget", "bash", "sh"]:
            assert tool not in TOOL_BINARY_ALLOWLIST
