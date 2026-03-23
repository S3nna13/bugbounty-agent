"""CLI entrypoint: bb-agent run scope.yaml"""

from __future__ import annotations

from pathlib import Path

import click

from BUGBOUNTY_AGENT.evidence.store import EvidenceStore
from BUGBOUNTY_AGENT.orchestrator.graph import run_graph
from BUGBOUNTY_AGENT.policy.audit import AuditLog
from BUGBOUNTY_AGENT.policy.schema import ScopeManifest


@click.group()
def main() -> None:
    """Autonomous Bug-Bounty Agent — authorized scope only."""


@main.command("run")
@click.argument("scope_yaml", type=click.Path(exists=True, dir_okay=False))
@click.option(
    "--data-dir",
    type=click.Path(path_type=Path),
    default=Path(".bb_agent_data"),
    help="SQLite + blob storage root",
)
@click.option("--code-path", type=click.Path(exists=True, file_okay=False), default=None)
def run_cmd(scope_yaml: str, data_dir: Path, code_path: str | None) -> None:
    """Run one engagement from a scope manifest (YAML)."""
    manifest = ScopeManifest.from_yaml(scope_yaml)
    store = EvidenceStore(data_dir)
    audit = AuditLog(data_dir / "audit.jsonl")
    eng = store.create_engagement(manifest.name, str(Path(scope_yaml).resolve()))
    audit.append(
        "engagement_started",
        {"name": manifest.name, "engagement_id": eng.id, "scope": str(scope_yaml)},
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
    )
    click.echo(f"Done. Steps: {state.get('steps')}")
    if state.get("report_path"):
        click.echo(f"Report: {state['report_path']}")
    if state.get("error"):
        click.echo(f"Error: {state['error']}", err=True)


if __name__ == "__main__":
    main()
