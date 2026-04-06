from pathlib import Path
from unittest.mock import patch, MagicMock
from BUGBOUNTY_AGENT.tools.runner import run_tool_with_retry, RunResult


def test_no_retry_on_timeout_when_disabled(tmp_path):
    """When retry_on_timeout=False, timeout (-1) should NOT trigger retry."""
    call_count = 0
    def fake_run_tool(*a, **kw):
        nonlocal call_count
        call_count += 1
        return RunResult(exit_code=-1, stdout_path=str(tmp_path / "out"),
                         stderr_path=str(tmp_path / "err"),
                         duration_ms=600000, argv=["sqlmap"], error="timeout")

    (tmp_path / "out").touch()
    (tmp_path / "err").touch()

    with patch("BUGBOUNTY_AGENT.tools.runner.run_tool", side_effect=fake_run_tool):
        result = run_tool_with_retry(
            ["sqlmap", "-u", "http://example.com"],
            stdout_path=tmp_path / "out", stderr_path=tmp_path / "err",
            retry_on_timeout=False,
        )
    assert call_count == 1, f"Expected 1 call, got {call_count} (retried on timeout!)"
    assert result.exit_code == -1


def test_retry_on_timeout_default_true(tmp_path):
    """Default behavior: timeout IS retried (backward compat)."""
    call_count = 0
    def fake_run_tool(*a, **kw):
        nonlocal call_count
        call_count += 1
        if call_count < 3:
            return RunResult(exit_code=-1, stdout_path=str(tmp_path / "out"),
                             stderr_path=str(tmp_path / "err"),
                             duration_ms=600000, argv=["subfinder"], error="timeout")
        return RunResult(exit_code=0, stdout_path=str(tmp_path / "out"),
                         stderr_path=str(tmp_path / "err"),
                         duration_ms=1000, argv=["subfinder"])

    (tmp_path / "out").touch()
    (tmp_path / "err").touch()

    with patch("BUGBOUNTY_AGENT.tools.runner.run_tool", side_effect=fake_run_tool):
        result = run_tool_with_retry(
            ["subfinder", "-d", "example.com"],
            stdout_path=tmp_path / "out", stderr_path=tmp_path / "err",
            max_attempts=3,
        )
    assert call_count == 3
    assert result.exit_code == 0


def test_launch_failure_still_retried_when_timeout_disabled(tmp_path):
    """Exit code -2 (launch failure) should still retry even when retry_on_timeout=False."""
    call_count = 0
    def fake_run_tool(*a, **kw):
        nonlocal call_count
        call_count += 1
        if call_count == 1:
            return RunResult(exit_code=-2, stdout_path=str(tmp_path / "out"),
                             stderr_path=str(tmp_path / "err"),
                             duration_ms=100, argv=["nuclei"], error="launch_failed")
        return RunResult(exit_code=0, stdout_path=str(tmp_path / "out"),
                         stderr_path=str(tmp_path / "err"),
                         duration_ms=5000, argv=["nuclei"])

    (tmp_path / "out").touch()
    (tmp_path / "err").touch()

    with patch("BUGBOUNTY_AGENT.tools.runner.run_tool", side_effect=fake_run_tool):
        result = run_tool_with_retry(
            ["nuclei", "-l", "urls.txt"],
            stdout_path=tmp_path / "out", stderr_path=tmp_path / "err",
            retry_on_timeout=False,
            max_attempts=3,
        )
    assert call_count == 2
    assert result.exit_code == 0
