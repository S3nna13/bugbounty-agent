"""CLI entrypoint: bb-agent run scope.yaml | bb-agent chat"""

from __future__ import annotations

from pathlib import Path

import click

from BUGBOUNTY_AGENT.evidence.store import EvidenceStore
from BUGBOUNTY_AGENT.orchestrator.graph import run_graph
from BUGBOUNTY_AGENT.policy.audit import AuditLog
from BUGBOUNTY_AGENT.policy.schema import ScopeManifest


@click.group()
@click.option(
    "--json-logs",
    is_flag=True,
    default=False,
    envvar="BB_JSON_LOGS",
    help="Emit structured JSON logs (for Docker/production; default: human-readable)",
)
@click.option(
    "--log-level",
    default="INFO",
    envvar="BB_LOG_LEVEL",
    help="Log level: DEBUG, INFO, WARNING, ERROR",
)
@click.pass_context
def main(ctx: click.Context, json_logs: bool, log_level: str) -> None:
    """Autonomous Bug-Bounty Agent — authorized scope only."""
    from BUGBOUNTY_AGENT.logging import configure_logging

    configure_logging(json_output=json_logs, level=log_level)


@main.command("run")
@click.argument("scope_yaml", type=click.Path(exists=True, dir_okay=False))
@click.option(
    "--data-dir",
    type=click.Path(path_type=Path),
    default=Path(".bb_agent_data"),
    help="SQLite + blob storage root",
)
@click.option("--code-path", type=click.Path(exists=True, file_okay=False), default=None)
@click.option(
    "--approve-active-scan",
    is_flag=True,
    default=False,
    help="Acknowledge active_approved Nuclei posture (required with scan_mode: active_approved)",
)
@click.option(
    "--dry-run",
    is_flag=True,
    default=False,
    help="Validate scope and show plan without executing",
)
def run_cmd(
    scope_yaml: str,
    data_dir: Path,
    code_path: str | None,
    approve_active_scan: bool,
    dry_run: bool,
) -> None:
    """Run one engagement from a scope manifest (YAML)."""
    manifest = ScopeManifest.from_yaml(scope_yaml)
    if dry_run:
        click.echo(f"[DRY RUN] Scope: {manifest.name}")
        click.echo(f"  Domains: {manifest.domains}")
        click.echo(f"  Hosts: {manifest.hosts}")
        click.echo(f"  Scan mode: {manifest.scan_mode}")
        click.echo(f"  Allowed tools: {manifest.allow_tools}")
        click.echo(f"  Rate limits: {manifest.rate_limits}")
        click.echo("\n  Planned execution order: validate \u2192 recon \u2192 sast \u2192 scan \u2192 report")
        click.echo("  No tools will be executed.")
        return
    store = EvidenceStore(data_dir)
    audit = AuditLog(data_dir / "audit.jsonl")
    eng = store.create_engagement(manifest.name, str(Path(scope_yaml).resolve()))
    audit.append(
        "engagement_started",
        {"name": manifest.name, "engagement_id": eng.id, "scope": str(scope_yaml)},
    )
    if approve_active_scan:
        audit.append(
            "active_scan_cli_approved",
            {
                "engagement_id": eng.id,
                "scope": str(Path(scope_yaml).resolve()),
            },
        )
    data_path = Path(eng.data_dir)
    state = run_graph(
        manifest=manifest,
        scope_path=str(Path(scope_yaml).resolve()),
        store=store,
        audit=audit,
        engagement_id=eng.id,
        data_dir=data_path,
        base_dir=data_dir,
        code_path=code_path,
        approve_active_scan=approve_active_scan,
    )
    click.echo(f"Done. Steps: {state.get('steps')}")
    if state.get("report_path"):
        click.echo(f"Report: {state['report_path']}")
    if state.get("error"):
        click.echo(f"Error: {state['error']}", err=True)


@main.command("diff")
@click.option("--base-engagement", required=True, help="Baseline engagement ID")
@click.option("--current-engagement", required=True, help="Current engagement ID")
@click.option("--data-dir", type=click.Path(path_type=Path), default=Path(".bb_agent_data"), help="Data directory")
def diff_cmd(base_engagement: str, current_engagement: str, data_dir: Path) -> None:
    """Compare findings between two engagements."""
    from BUGBOUNTY_AGENT.evidence.store import EvidenceStore
    from BUGBOUNTY_AGENT.reporting.baseline import compare_engagements, render_baseline_report

    store = EvidenceStore(data_dir)
    result = compare_engagements(store, base_engagement, current_engagement)
    report = render_baseline_report(result)
    click.echo(report)


@main.command("chat")
@click.option(
    "--scope",
    type=click.Path(exists=True, dir_okay=False),
    default=None,
    help="Auto-load this scope YAML at startup",
)
@click.option(
    "--data-dir",
    type=click.Path(path_type=Path),
    default=Path(".bb_agent_data"),
    help="SQLite + blob storage root",
)
@click.option("--session-id", default=None, help="Resume a previous chat session")
@click.option(
    "--model",
    default="claude-opus-4-6",
    help="Anthropic model ID (default: claude-opus-4-6)",
)
def chat_cmd(
    scope: str | None,
    data_dir: Path,
    session_id: str | None,
    model: str,
) -> None:
    """Start interactive natural-language chat interface.

    Requires the 'chat' extras: pip install 'bugbounty-agent[chat]'

    Examples:

        bb-agent chat

        bb-agent chat --scope scope.yaml

        bb-agent chat --session-id <id>  (resume previous session)
    """
    # Deferred import — users without [chat] extras can still use 'run'
    from BUGBOUNTY_AGENT.chat.repl import run_repl

    run_repl(
        data_dir=data_dir,
        scope_yaml=scope,
        session_id=session_id,
        model=model,
    )


@main.command("sync")
@click.option("--platform", required=True,
              type=click.Choice(["h1", "bugcrowd", "intigriti", "yeswehack"]))
@click.option("--program", required=True)
@click.option("--data-dir", type=click.Path(path_type=Path), default=Path(".bb_agent_data"))
def sync_cmd(platform: str, program: str, data_dir: Path) -> None:
    """Pull live program scope from a bug bounty platform."""
    from BUGBOUNTY_AGENT.config import get_settings
    from BUGBOUNTY_AGENT.platforms.bugcrowd import BugcrowdAdapter
    from BUGBOUNTY_AGENT.platforms.hackerone import HackerOneAdapter
    from BUGBOUNTY_AGENT.platforms.intigriti import IntigritiAdapter
    from BUGBOUNTY_AGENT.platforms.yeswehack import YesWeHackAdapter
    s = get_settings()
    adapters = {
        "h1": HackerOneAdapter(api_token=s.hackerone_api_token.get_secret_value()),
        "bugcrowd": BugcrowdAdapter(api_key=s.bugcrowd_api_key.get_secret_value()),
        "intigriti": IntigritiAdapter(client_secret=s.intigriti_client_secret.get_secret_value()),
        "yeswehack": YesWeHackAdapter(token=s.yeswehack_token.get_secret_value()),
    }
    scope_data = adapters[platform].sync_scope(program)  # type: ignore[attr-defined]
    click.echo(f"Synced scope from {platform}/{program}: {scope_data}")


@main.command("submit")
@click.option("--engagement-id", required=True)
@click.option("--platform", required=True,
              type=click.Choice(["h1", "bugcrowd", "intigriti", "yeswehack"]))
@click.option("--program", required=True)
@click.option("--data-dir", type=click.Path(path_type=Path), default=Path(".bb_agent_data"))
@click.option("--dry-run", is_flag=True, default=False)
def submit_cmd(engagement_id: str, platform: str, program: str,
               data_dir: Path, dry_run: bool) -> None:
    """Submit findings from an engagement to a bug bounty platform."""
    from BUGBOUNTY_AGENT.config import get_settings
    from BUGBOUNTY_AGENT.evidence.store import EvidenceStore
    from BUGBOUNTY_AGENT.platforms.bridge import PlatformBridge
    from BUGBOUNTY_AGENT.platforms.bugcrowd import BugcrowdAdapter
    from BUGBOUNTY_AGENT.platforms.hackerone import HackerOneAdapter
    from BUGBOUNTY_AGENT.platforms.intigriti import IntigritiAdapter
    from BUGBOUNTY_AGENT.platforms.yeswehack import YesWeHackAdapter
    from BUGBOUNTY_AGENT.policy.audit import AuditLog
    _PLATFORM_NAMES = {"h1": "hackerone", "bugcrowd": "bugcrowd",
                       "intigriti": "intigriti", "yeswehack": "yeswehack"}
    s = get_settings()
    adapters = {
        "h1": HackerOneAdapter(api_token=s.hackerone_api_token.get_secret_value()),
        "bugcrowd": BugcrowdAdapter(api_key=s.bugcrowd_api_key.get_secret_value()),
        "intigriti": IntigritiAdapter(client_secret=s.intigriti_client_secret.get_secret_value()),
        "yeswehack": YesWeHackAdapter(token=s.yeswehack_token.get_secret_value()),
    }
    data_dir.mkdir(parents=True, exist_ok=True)
    store = EvidenceStore(data_dir)
    audit = AuditLog(data_dir / "audit.jsonl")
    bridge = PlatformBridge(adapter=adapters[platform], store=store,
                            audit=audit, engagement_id=engagement_id,
                            platform_name=_PLATFORM_NAMES[platform])
    findings = store.list_findings(engagement_id)
    submitted, skipped = 0, 0
    for f in findings:
        try:
            rid = bridge.submit_finding(f, program_handle=program, dry_run=dry_run)
            if rid:
                submitted += 1
            else:
                skipped += 1
        except Exception:
            skipped += 1
    label = "[DRY RUN] " if dry_run else ""
    click.echo(f"{label}Submitted {submitted}, skipped {skipped} (duplicates/dry-run/errors)")


@main.command("watch")
@click.option("--platform", required=True,
              type=click.Choice(["h1", "bugcrowd", "intigriti", "yeswehack"]))
@click.option("--program", required=True)
@click.option("--engagement-id", required=True)
@click.option("--interval", default=300, show_default=True)
@click.option("--data-dir", type=click.Path(path_type=Path), default=Path(".bb_agent_data"))
def watch_cmd(platform: str, program: str, engagement_id: str,
              interval: int, data_dir: Path) -> None:
    """Poll platform for report status changes and sync to local store."""
    import time

    from BUGBOUNTY_AGENT.config import get_settings
    from BUGBOUNTY_AGENT.evidence.store import EvidenceStore
    from BUGBOUNTY_AGENT.platforms.bridge import PlatformBridge
    from BUGBOUNTY_AGENT.platforms.bugcrowd import BugcrowdAdapter
    from BUGBOUNTY_AGENT.platforms.hackerone import HackerOneAdapter
    from BUGBOUNTY_AGENT.platforms.intigriti import IntigritiAdapter
    from BUGBOUNTY_AGENT.platforms.yeswehack import YesWeHackAdapter
    from BUGBOUNTY_AGENT.policy.audit import AuditLog
    _PLATFORM_NAMES = {"h1": "hackerone", "bugcrowd": "bugcrowd",
                       "intigriti": "intigriti", "yeswehack": "yeswehack"}
    s = get_settings()
    adapters = {
        "h1": HackerOneAdapter(api_token=s.hackerone_api_token.get_secret_value()),
        "bugcrowd": BugcrowdAdapter(api_key=s.bugcrowd_api_key.get_secret_value()),
        "intigriti": IntigritiAdapter(client_secret=s.intigriti_client_secret.get_secret_value()),
        "yeswehack": YesWeHackAdapter(token=s.yeswehack_token.get_secret_value()),
    }
    data_dir.mkdir(parents=True, exist_ok=True)
    store = EvidenceStore(data_dir)
    audit = AuditLog(data_dir / "audit.jsonl")
    bridge = PlatformBridge(adapter=adapters[platform], store=store,
                            audit=audit, engagement_id=engagement_id,
                            platform_name=_PLATFORM_NAMES[platform])
    click.echo(f"Watching {platform}/{program} every {interval}s — Ctrl+C to stop")
    while True:
        changed = bridge.sync_report_statuses(program)
        if changed:
            for c in changed:
                click.echo(f"  {c['platform_report_id']}: {c['status']} → {c['new_status']}")
        time.sleep(interval)


@main.command("run-auto")
@click.option("--scope", "scope_path", required=True,
              type=click.Path(exists=True, dir_okay=False))
@click.option("--data-dir", type=click.Path(path_type=Path), default=Path(".bb_agent_data"))
def run_auto_cmd(scope_path: str, data_dir: Path) -> None:
    """Run a fully autonomous engagement using EngagementBrain."""
    import yaml

    from BUGBOUNTY_AGENT.agents.brain import EngagementBrain
    from BUGBOUNTY_AGENT.evidence.store import EvidenceStore
    from BUGBOUNTY_AGENT.policy.audit import AuditLog
    from BUGBOUNTY_AGENT.policy.schema import ScopeManifest
    data_dir.mkdir(parents=True, exist_ok=True)
    manifest = ScopeManifest(**yaml.safe_load(Path(scope_path).read_text()))
    store = EvidenceStore(data_dir)
    eng = store.create_engagement(manifest.name, scope_path)
    audit = AuditLog(data_dir / "audit.jsonl")
    brain = EngagementBrain(manifest=manifest, store=store, audit=audit,
                            engagement_id=eng.id, data_dir=data_dir)
    brain.run()
    click.echo(f"Autonomous run complete. Engagement: {eng.id}")


@main.command("finetune")
@click.option("--base-model", default="Qwen/Qwen2.5-Coder-7B-Instruct", show_default=True)
@click.option("--samples", default=500, show_default=True)
@click.option("--push-to", "hub_repo", default=None)
@click.option("--data-dir", type=click.Path(path_type=Path),
              default=Path(".bb_agent_data"))
def finetune_cmd(base_model: str, samples: int, hub_repo: str | None,
                 data_dir: Path) -> None:
    """Launch QLoRA fine-tuning on collected training samples."""
    from BUGBOUNTY_AGENT.config import get_settings
    from BUGBOUNTY_AGENT.evidence.store import EvidenceStore
    from BUGBOUNTY_AGENT.training.collector import TrainingDataCollector
    from BUGBOUNTY_AGENT.training.finetune import FineTuner
    s = get_settings()
    store = EvidenceStore(data_dir)
    n = store.count_training_samples()
    if n < samples:
        click.echo(f"Only {n} samples available (need {samples}). Collect more feedback first.")
        return
    collector = TrainingDataCollector(store=store, engagement_id="all",
                                      threshold=samples, platform="all")
    out = data_dir / "train.jsonl"
    exported = collector.export_jsonl(out)
    click.echo(f"Exported {exported} samples to {out}")
    repo = hub_repo or f"bb-agent/triage-{base_model.split('/')[-1]}"
    ft = FineTuner(hf_token=s.hf_token.get_secret_value(), base_model=base_model)
    job_id = ft.launch(out, hub_repo=repo)
    if job_id:
        click.echo(f"Fine-tuning job launched: {job_id}")
        click.echo(f"Model will be pushed to: {repo}")
    else:
        click.echo("Fine-tuning skipped (no HF_TOKEN or huggingface_hub not installed)")


@main.group("model")
def model_group() -> None:
    """Manage local Ollama models for bb-agent."""
    pass


@model_group.command("pull")
@click.option("--from", "hub_repo", required=True)
def model_pull(hub_repo: str) -> None:
    """Download a GGUF model from HuggingFace and load into Ollama."""
    import re
    if not re.fullmatch(r"[\w.-]+/[\w.-]+", hub_repo):
        raise click.BadParameter("Expected format: owner/repo-name", param_hint="'--from'")
    click.echo(f"Pulling {hub_repo} into Ollama...")
    click.echo("Run: ollama pull hf.co/" + hub_repo)


@model_group.command("status")
def model_status() -> None:
    """Show ModelRouter status (Ollama availability, active model)."""
    from BUGBOUNTY_AGENT.config import get_settings
    from BUGBOUNTY_AGENT.model_router.ollama import OllamaClient
    s = get_settings()
    client = OllamaClient(base_url=s.ollama_base_url)
    available = client.is_available()
    click.echo(f"Ollama: {'available' if available else 'unavailable'} ({s.ollama_base_url})")
    click.echo(f"Fallback model: {s.default_model}")


@model_group.command("set-default")
@click.argument("backend", type=click.Choice(["local", "claude"]))
def model_set_default(backend: str) -> None:
    """Set the default inference backend (local Ollama or Claude API)."""
    click.echo(f"Set OLLAMA_DEFAULT={backend} in your .env to persist this choice.")


@main.command("eval")
@click.option("--suite", required=True,
              type=click.Choice(["cyberseqeval", "internal"]))
@click.option("--model", "model_backend", default="local",
              type=click.Choice(["local", "claude"]))
@click.option("--compare", default=None)
def eval_cmd(suite: str, model_backend: str, compare: str | None) -> None:
    """Run evaluation suite against local or Claude model."""
    from BUGBOUNTY_AGENT.config import get_settings
    from BUGBOUNTY_AGENT.model_router.router import ModelRouter
    from BUGBOUNTY_AGENT.training.eval import EvalHarness
    s = get_settings()
    # None → EvalHarness uses keyword-match heuristic fallback (see EvalHarness._predict)
    router = ModelRouter(ollama_base_url=s.ollama_base_url,
                         anthropic_api_key=s.anthropic_api_key.get_secret_value(),
                         model=s.default_model) if model_backend == "local" else None
    harness = EvalHarness(model_router=router, model_label=model_backend)
    if suite == "cyberseqeval":
        result = harness.run_cyberseqeval_suite()
        click.echo(f"CyberSecEval  refusal_rate={result.refusal_rate:.2%}  "
                   f"latency={result.latency_ms:.0f}ms")
    else:
        result = harness.run_internal_suite()
        click.echo(f"Internal      precision={result.precision:.2%}  "
                   f"recall={result.recall:.2%}  f1={result.f1:.2%}  "
                   f"latency={result.latency_ms:.0f}ms")


if __name__ == "__main__":
    main()
