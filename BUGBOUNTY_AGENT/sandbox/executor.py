"""Container-based tool executor for sandboxed tool invocation."""
from __future__ import annotations
import logging
import subprocess
import shlex
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

ALLOWED_ENV_KEYS = {"PATH", "HOME", "LANG", "LC_ALL", "TERM"}

class ContainerExecutor:
    """Execute tools inside an isolated Docker container."""

    def __init__(self, image: str = "bugbounty-tools:latest", workspace: Path | None = None):
        self.image = image
        self.workspace = workspace or Path("/tmp/bb_workspace")
        self.workspace.mkdir(parents=True, exist_ok=True)

    def run(
        self,
        argv: list[str],
        *,
        timeout: int = 300,
        env: dict[str, str] | None = None,
        network: str = "none",
    ) -> tuple[int, str, str]:
        """Run argv inside a container. Returns (exit_code, stdout, stderr)."""
        safe_env = {k: v for k, v in (env or {}).items() if k in ALLOWED_ENV_KEYS}

        docker_cmd = [
            "docker", "run", "--rm",
            "--network", network,
            "--cap-drop", "ALL",
            "--no-new-privileges",
            "--read-only",
            "--tmpfs", "/tmp:size=100m",
            "-v", f"{self.workspace}:/workspace:rw",
            "--workdir", "/workspace",
        ]
        for k, v in safe_env.items():
            docker_cmd += ["-e", f"{k}={v}"]
        docker_cmd.append(self.image)
        docker_cmd.extend(argv)

        try:
            result = subprocess.run(
                docker_cmd,
                capture_output=True,
                text=True,
                timeout=timeout,
            )
            return result.returncode, result.stdout, result.stderr
        except subprocess.TimeoutExpired as exc:
            # Kill the container on timeout
            try:
                ps_result = subprocess.run(
                    ["docker", "ps", "-q", "--filter", f"ancestor={self.image}"],
                    capture_output=True, text=True, timeout=5
                )
                for cid in ps_result.stdout.strip().splitlines():
                    subprocess.run(["docker", "kill", cid], timeout=5)
            except Exception as kill_exc:
                logger.warning("container_kill_failed: %s", kill_exc)
            raise TimeoutError(f"Tool timed out after {timeout}s") from exc
        except FileNotFoundError:
            logger.warning("docker_not_available: falling back to host execution")
            return self._run_host(argv, timeout=timeout, env=safe_env)

    def _run_host(self, argv: list[str], *, timeout: int, env: dict[str, str]) -> tuple[int, str, str]:
        """Fallback: run on host with restricted env and kill on timeout."""
        import os
        minimal_env = {k: os.environ.get(k, "") for k in ALLOWED_ENV_KEYS if k in os.environ}
        minimal_env.update(env)
        try:
            proc = subprocess.Popen(
                list(argv),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=minimal_env,
                text=True,
            )
            try:
                stdout, stderr = proc.communicate(timeout=timeout)
                return proc.returncode, stdout, stderr
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
                raise TimeoutError(f"Tool timed out after {timeout}s")
        except FileNotFoundError as exc:
            raise RuntimeError(f"Tool not found: {argv[0]}") from exc
