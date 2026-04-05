"""Container-based tool executor for sandboxed tool invocation."""
from __future__ import annotations

import logging
import re
import subprocess
from pathlib import Path

logger = logging.getLogger(__name__)

ALLOWED_ENV_KEYS = {"PATH", "HOME", "LANG", "LC_ALL", "TERM"}

# Docker flag prefixes that must never appear in user-supplied argv.
_DANGEROUS_FLAG_PREFIXES: tuple[str, ...] = (
    "--privileged",
    "-v=", "-v ",
    "--volume",
    "--cap-add",
    "--device",
    "--pid=",
    "--pid ",
    "--net=",
    "--net ",
    "--network=",
    "--network ",
    "--security-opt",
    "--ipc=",
    "--ipc ",
)

# Compiled regex for fast matching: any arg that *starts* with a dangerous prefix.
_DANGEROUS_FLAG_RE = re.compile(
    r"^(?:"
    + "|".join(re.escape(p.rstrip(" ")) for p in _DANGEROUS_FLAG_PREFIXES)
    + r")(?:=.*|$)",
)


def validate_argv(argv: list[str]) -> None:
    """Raise ValueError if any element of *argv* looks like a dangerous Docker flag.

    This prevents crafted tool arguments from being interpreted as Docker
    runtime flags when they are appended after the image name.
    """
    for arg in argv:
        if _DANGEROUS_FLAG_RE.match(arg):
            raise ValueError(
                f"Dangerous Docker flag detected in argv: {arg!r}. "
                "Tool arguments must not contain Docker runtime flags."
            )


class ContainerExecutor:
    """Execute tools inside an isolated Docker container."""

    def __init__(
        self,
        image: str = "bugbounty-tools:latest",
        workspace: Path | None = None,
        *,
        allow_host_fallback: bool = False,
    ):
        self.image = image
        self.workspace = workspace or Path("/tmp/bb_workspace")
        self.workspace.mkdir(parents=True, exist_ok=True)
        self.allow_host_fallback = allow_host_fallback

    def run(
        self,
        argv: list[str],
        *,
        timeout: int = 300,
        env: dict[str, str] | None = None,
        network: str = "none",
    ) -> tuple[int, str, str]:
        """Run argv inside a container. Returns (exit_code, stdout, stderr)."""
        # H2/H3: Reject argv elements that look like dangerous Docker flags.
        validate_argv(argv)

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
        # H2: Insert '--' to terminate Docker flag parsing before image + argv.
        docker_cmd.append("--")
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
        except FileNotFoundError as exc:
            if not self.allow_host_fallback:
                raise RuntimeError(
                    "Docker is not available and host fallback is disabled. "
                    "Set allow_host_fallback=True to allow host execution."
                ) from exc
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
            except subprocess.TimeoutExpired as exc:
                proc.kill()
                proc.wait()
                raise TimeoutError(f"Tool timed out after {timeout}s") from exc
        except FileNotFoundError as exc:
            raise RuntimeError(f"Tool not found: {argv[0]}") from exc
