"""Tests for sandbox/executor.py — ContainerExecutor."""
from __future__ import annotations

import subprocess
from pathlib import Path
from unittest.mock import MagicMock, patch, call

import pytest

from BUGBOUNTY_AGENT.sandbox.executor import ALLOWED_ENV_KEYS, ContainerExecutor


class TestContainerExecutorInit:
    def test_default_image_and_workspace(self, tmp_path: Path) -> None:
        with patch.object(Path, "mkdir"):
            ce = ContainerExecutor()
        assert ce.image == "bugbounty-tools:latest"

    def test_custom_image_and_workspace(self, tmp_path: Path) -> None:
        ws = tmp_path / "ws"
        ce = ContainerExecutor(image="custom:v1", workspace=ws)
        assert ce.image == "custom:v1"
        assert ce.workspace == ws
        assert ws.exists()


class TestContainerExecutorRun:
    def test_successful_run(self, tmp_path: Path) -> None:
        ce = ContainerExecutor(image="test:latest", workspace=tmp_path)
        mock_result = MagicMock()
        mock_result.returncode = 0
        mock_result.stdout = "output"
        mock_result.stderr = ""

        with patch("BUGBOUNTY_AGENT.sandbox.executor.subprocess.run", return_value=mock_result) as mock_run:
            code, out, err = ce.run(["echo", "hello"])

        assert code == 0
        assert out == "output"
        assert err == ""
        # Verify docker command structure
        args = mock_run.call_args[0][0]
        assert args[0] == "docker"
        assert "run" in args
        assert "--rm" in args
        assert "--cap-drop" in args
        assert "--no-new-privileges" in args
        assert "--read-only" in args

    def test_env_filtering(self, tmp_path: Path) -> None:
        ce = ContainerExecutor(workspace=tmp_path)
        mock_result = MagicMock()
        mock_result.returncode = 0
        mock_result.stdout = ""
        mock_result.stderr = ""

        with patch("BUGBOUNTY_AGENT.sandbox.executor.subprocess.run", return_value=mock_result) as mock_run:
            ce.run(["ls"], env={"PATH": "/usr/bin", "SECRET_KEY": "bad", "HOME": "/home/test"})

        args = mock_run.call_args[0][0]
        args_str = " ".join(args)
        # PATH and HOME are allowed, SECRET_KEY is not
        assert "PATH=/usr/bin" in args_str
        assert "HOME=/home/test" in args_str
        assert "SECRET_KEY" not in args_str

    def test_network_mode(self, tmp_path: Path) -> None:
        ce = ContainerExecutor(workspace=tmp_path)
        mock_result = MagicMock(returncode=0, stdout="", stderr="")

        with patch("BUGBOUNTY_AGENT.sandbox.executor.subprocess.run", return_value=mock_result) as mock_run:
            ce.run(["ls"], network="bridge")

        args = mock_run.call_args[0][0]
        idx = args.index("--network")
        assert args[idx + 1] == "bridge"

    def test_timeout_kills_container(self, tmp_path: Path) -> None:
        ce = ContainerExecutor(workspace=tmp_path)

        # subprocess.run raises TimeoutExpired
        mock_exc = subprocess.TimeoutExpired(cmd=["docker"], timeout=5)
        ps_result = MagicMock()
        ps_result.stdout = "abc123\n"

        with patch("BUGBOUNTY_AGENT.sandbox.executor.subprocess.run") as mock_run:
            mock_run.side_effect = [mock_exc, ps_result, MagicMock()]
            with pytest.raises(TimeoutError, match="timed out"):
                ce.run(["long-running"], timeout=5)

    def test_docker_not_found_falls_back_to_host(self, tmp_path: Path) -> None:
        ce = ContainerExecutor(workspace=tmp_path, allow_host_fallback=True)

        with patch("BUGBOUNTY_AGENT.sandbox.executor.subprocess.run", side_effect=FileNotFoundError):
            with patch.object(ce, "_run_host", return_value=(0, "host_out", "")) as mock_host:
                code, out, err = ce.run(["echo", "hi"])

        assert code == 0
        assert out == "host_out"
        mock_host.assert_called_once()


class TestRunHost:
    def test_successful_host_run(self, tmp_path: Path) -> None:
        ce = ContainerExecutor(workspace=tmp_path)

        mock_proc = MagicMock()
        mock_proc.communicate.return_value = ("stdout", "stderr")
        mock_proc.returncode = 0

        with patch("BUGBOUNTY_AGENT.sandbox.executor.subprocess.Popen", return_value=mock_proc):
            code, out, err = ce._run_host(["echo", "hi"], timeout=10, env={})

        assert code == 0
        assert out == "stdout"
        assert err == "stderr"

    def test_host_timeout_kills_process(self, tmp_path: Path) -> None:
        ce = ContainerExecutor(workspace=tmp_path)

        mock_proc = MagicMock()
        mock_proc.communicate.side_effect = subprocess.TimeoutExpired(cmd=["x"], timeout=5)
        mock_proc.returncode = -9

        with patch("BUGBOUNTY_AGENT.sandbox.executor.subprocess.Popen", return_value=mock_proc):
            with pytest.raises(TimeoutError, match="timed out"):
                ce._run_host(["slow"], timeout=5, env={})

        mock_proc.kill.assert_called_once()

    def test_host_tool_not_found(self, tmp_path: Path) -> None:
        ce = ContainerExecutor(workspace=tmp_path)

        with patch("BUGBOUNTY_AGENT.sandbox.executor.subprocess.Popen", side_effect=FileNotFoundError):
            with pytest.raises(RuntimeError, match="Tool not found"):
                ce._run_host(["nonexistent"], timeout=10, env={})


class TestAllowedEnvKeys:
    def test_contains_expected_keys(self) -> None:
        assert "PATH" in ALLOWED_ENV_KEYS
        assert "HOME" in ALLOWED_ENV_KEYS
        assert "LANG" in ALLOWED_ENV_KEYS
