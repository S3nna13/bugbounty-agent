"""ProjectDiscovery notify -- real-time alerts to Slack/Discord/Telegram."""

from __future__ import annotations

from pathlib import Path

from BUGBOUNTY_AGENT.tools.runner import RunResult, run_tool, which_or_raise


def send_notify(
    message: str,
    work_dir: Path,
    *,
    provider_config: str | None = None,
    timeout: int = 30,
) -> RunResult:
    """Send *message* via ProjectDiscovery notify.

    Equivalent to: ``echo <message> | notify -silent [-provider-config <config>]``

    The message is written to a temporary file and piped via ``-i`` flag
    to avoid shell injection through ``echo |``.
    """
    if not message or not message.strip():
        raise ValueError("Message must not be empty")
    exe = which_or_raise("notify")
    msg_file = work_dir / "notify_input.txt"
    msg_file.write_text(message)
    err = work_dir / "notify.err"
    argv = [exe, "-silent", "-i", str(msg_file)]
    if provider_config is not None:
        argv.extend(["-provider-config", provider_config])
    return run_tool(
        argv,
        cwd=work_dir,
        timeout_sec=float(timeout),
        stdout_path=work_dir / "notify.stdout",
        stderr_path=err,
    )
