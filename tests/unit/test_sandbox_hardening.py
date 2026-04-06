"""Tests for WS2 sandbox hardening — host fallback, flag injection, retry, error field."""
from __future__ import annotations

import logging
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from BUGBOUNTY_AGENT.sandbox.executor import ContainerExecutor, validate_argv


# ---------------------------------------------------------------------------
# C3: Host fallback blocked / allowed
# ---------------------------------------------------------------------------


class TestHostFallbackControl:
    """C3 — allow_host_fallback flag on ContainerExecutor."""

    def test_fallback_blocked_by_default(self, tmp_path: Path) -> None:
        """When Docker is missing and allow_host_fallback=False (default),
        a RuntimeError must be raised — never silently run on host."""
        ce = ContainerExecutor(workspace=tmp_path)
        assert ce.allow_host_fallback is False

        with patch(
            "BUGBOUNTY_AGENT.sandbox.executor.subprocess.run",
            side_effect=FileNotFoundError,
        ):
            with pytest.raises(RuntimeError, match="Docker is not available"):
                ce.run(["echo", "hello"])

    def test_fallback_allowed_when_opted_in(self, tmp_path: Path) -> None:
        """When allow_host_fallback=True, FileNotFoundError should fall back
        to _run_host and return its result."""
        ce = ContainerExecutor(workspace=tmp_path, allow_host_fallback=True)

        with patch(
            "BUGBOUNTY_AGENT.sandbox.executor.subprocess.run",
            side_effect=FileNotFoundError,
        ):
            with patch.object(
                ce, "_run_host", return_value=(0, "host_out", "")
            ) as mock_host:
                code, out, err = ce.run(["echo", "hi"])

        assert code == 0
        assert out == "host_out"
        mock_host.assert_called_once()


# ---------------------------------------------------------------------------
# H2 / H3: Docker flag injection prevention
# ---------------------------------------------------------------------------


class TestDockerFlagInjection:
    """H2 + H3 — argv elements must not inject Docker flags."""

    @pytest.mark.parametrize(
        "malicious_arg",
        [
            "--privileged",
            "--privileged=true",
            "-v=/host:/container",
            "--volume=/host:/container",
            "--cap-add=SYS_ADMIN",
            "--device=/dev/sda",
            "--pid=host",
            "--net=host",
            "--network=host",  # override --network none
            "--security-opt=apparmor:unconfined",
            "--ipc=host",
        ],
    )
    def test_dangerous_flag_rejected(self, tmp_path: Path, malicious_arg: str) -> None:
        ce = ContainerExecutor(workspace=tmp_path)
        with pytest.raises(ValueError, match="Dangerous Docker flag"):
            ce.run([malicious_arg, "echo", "pwned"])

    def test_validate_argv_passes_clean_args(self) -> None:
        # Normal tool arguments should pass validation fine
        validate_argv(["--target", "example.com", "-o", "results.json"])

    def test_validate_argv_rejects_privileged(self) -> None:
        with pytest.raises(ValueError, match="Dangerous Docker flag"):
            validate_argv(["--privileged", "--target", "example.com"])

    def test_double_dash_present_in_docker_cmd(self, tmp_path: Path) -> None:
        """The generated docker command must contain '--' before the image name
        to terminate Docker flag parsing."""
        ce = ContainerExecutor(workspace=tmp_path)
        mock_result = MagicMock(returncode=0, stdout="ok", stderr="")

        with patch(
            "BUGBOUNTY_AGENT.sandbox.executor.subprocess.run",
            return_value=mock_result,
        ) as mock_run:
            ce.run(["echo", "hello"])

        args = mock_run.call_args[0][0]
        # '--' must appear right before the image name
        dd_idx = args.index("--")
        assert args[dd_idx + 1] == ce.image


# ---------------------------------------------------------------------------
# C4: run_tool logging + RunResult.error (A2)
# ---------------------------------------------------------------------------


class TestRunToolLogging:
    """C4 — run_tool must log exceptions, not swallow silently."""

    @patch(
        "BUGBOUNTY_AGENT.tools.runner.subprocess.Popen",
        side_effect=OSError("popen failed"),
    )
    def test_exception_logged(self, _mock_popen: MagicMock, tmp_path: Path) -> None:
        from BUGBOUNTY_AGENT.tools.runner import run_tool

        with patch("BUGBOUNTY_AGENT.tools.runner.logger") as mock_logger:
            result = run_tool(
                ["/usr/bin/httpx", "-l", "hosts.txt"],
                stdout_path=tmp_path / "out.txt",
                stderr_path=tmp_path / "err.txt",
            )

        assert result.exit_code == -2
        mock_logger.error.assert_called_once()
        # exc_info=True must be passed for traceback capture
        _, call_kwargs = mock_logger.error.call_args
        assert call_kwargs.get("exc_info") is True


class TestRunResultError:
    """A2 — RunResult.error field populated on failure."""

    def test_error_field_default_empty(self) -> None:
        from BUGBOUNTY_AGENT.tools.runner import RunResult

        r = RunResult(
            exit_code=0,
            stdout_path="/a",
            stderr_path="/b",
            duration_ms=100,
            argv=["x"],
        )
        assert r.error == ""

    @patch(
        "BUGBOUNTY_AGENT.tools.runner.subprocess.Popen",
        side_effect=OSError("popen failed"),
    )
    def test_error_field_populated_on_failure(
        self, _mock: MagicMock, tmp_path: Path
    ) -> None:
        from BUGBOUNTY_AGENT.tools.runner import run_tool

        result = run_tool(
            ["/usr/bin/httpx", "-l", "hosts.txt"],
            stdout_path=tmp_path / "out.txt",
            stderr_path=tmp_path / "err.txt",
        )
        assert result.exit_code == -2
        assert "popen failed" in result.error


# ---------------------------------------------------------------------------
# A1: run_tool_with_retry
# ---------------------------------------------------------------------------


class TestRunToolWithRetry:
    """A1 — tenacity-based retry wrapper for transient failures."""

    @patch("BUGBOUNTY_AGENT.tools.runner.run_tool")
    def test_retries_on_transient_exit_codes(
        self, mock_run: MagicMock, tmp_path: Path
    ) -> None:
        from BUGBOUNTY_AGENT.tools.runner import RunResult, run_tool_with_retry

        fail = RunResult(
            exit_code=-2,
            stdout_path=str(tmp_path / "o"),
            stderr_path=str(tmp_path / "e"),
            duration_ms=10,
            argv=["httpx"],
            error="launch failed",
        )
        success = RunResult(
            exit_code=0,
            stdout_path=str(tmp_path / "o"),
            stderr_path=str(tmp_path / "e"),
            duration_ms=50,
            argv=["httpx"],
        )
        mock_run.side_effect = [fail, success]

        result = run_tool_with_retry(
            ["/usr/bin/httpx", "-l", "hosts.txt"],
            stdout_path=tmp_path / "o",
            stderr_path=tmp_path / "e",
        )
        assert result.exit_code == 0
        assert mock_run.call_count == 2

    @patch("BUGBOUNTY_AGENT.tools.runner.run_tool")
    def test_gives_up_after_max_attempts(
        self, mock_run: MagicMock, tmp_path: Path
    ) -> None:
        from BUGBOUNTY_AGENT.tools.runner import RunResult, run_tool_with_retry

        fail = RunResult(
            exit_code=-1,
            stdout_path=str(tmp_path / "o"),
            stderr_path=str(tmp_path / "e"),
            duration_ms=10,
            argv=["httpx"],
            error="timeout",
        )
        mock_run.return_value = fail

        result = run_tool_with_retry(
            ["/usr/bin/httpx", "-l", "hosts.txt"],
            stdout_path=tmp_path / "o",
            stderr_path=tmp_path / "e",
            max_attempts=3,
        )
        # Should have tried 3 times then returned the last failure
        assert result.exit_code == -1
        assert mock_run.call_count == 3

    @patch("BUGBOUNTY_AGENT.tools.runner.run_tool")
    def test_no_retry_on_success(
        self, mock_run: MagicMock, tmp_path: Path
    ) -> None:
        from BUGBOUNTY_AGENT.tools.runner import RunResult, run_tool_with_retry

        ok = RunResult(
            exit_code=0,
            stdout_path=str(tmp_path / "o"),
            stderr_path=str(tmp_path / "e"),
            duration_ms=50,
            argv=["httpx"],
        )
        mock_run.return_value = ok

        result = run_tool_with_retry(
            ["/usr/bin/httpx", "-l", "hosts.txt"],
            stdout_path=tmp_path / "o",
            stderr_path=tmp_path / "e",
        )
        assert result.exit_code == 0
        assert mock_run.call_count == 1
