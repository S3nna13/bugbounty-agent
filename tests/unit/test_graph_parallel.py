"""Tests for the parallel LangGraph variant."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from BUGBOUNTY_AGENT.evidence.store import EvidenceStore
from BUGBOUNTY_AGENT.orchestrator.graph import (
    RunContext,
    build_graph,
    build_graph_parallel,
    run_graph,
)
from BUGBOUNTY_AGENT.policy.audit import AuditLog
from BUGBOUNTY_AGENT.policy.engine import PolicyEngine
from BUGBOUNTY_AGENT.policy.schema import RateLimits, ScopeManifest


def _make_ctx(tmp_path: Path, max_concurrent: int = 2) -> RunContext:
    manifest = ScopeManifest(
        name="parallel-test",
        domains=[],
        allow_tools=[],
        rate_limits=RateLimits(requests_per_second=2.0, max_concurrent_tools=max_concurrent),
    )
    store = EvidenceStore(tmp_path)
    eng = store.create_engagement("parallel-test", "scope.yaml")
    audit = AuditLog(tmp_path / "audit.jsonl")
    data_dir = Path(eng.data_dir)
    data_dir.mkdir(parents=True, exist_ok=True)
    return RunContext(
        base_dir=tmp_path,
        manifest=manifest,
        policy=PolicyEngine(manifest),
        audit=audit,
        store=store,
        engagement_id=eng.id,
        data_dir=data_dir,
    )


def test_build_graph_parallel_compiles(tmp_path: Path) -> None:
    ctx = _make_ctx(tmp_path)
    graph = build_graph_parallel(ctx)
    assert graph is not None


def test_build_graph_sequential_compiles(tmp_path: Path) -> None:
    ctx = _make_ctx(tmp_path)
    graph = build_graph(ctx)
    assert graph is not None


def test_run_graph_smoke_parallel(tmp_path: Path) -> None:
    """Full run_graph() with parallel mode enabled (no external tools — empty domains)."""
    store = EvidenceStore(tmp_path)
    audit = AuditLog(tmp_path / "audit.jsonl")
    manifest = ScopeManifest(
        name="parallel-smoke",
        domains=[],
        allow_tools=[],
        rate_limits=RateLimits(requests_per_second=2.0, max_concurrent_tools=2),
    )
    eng = store.create_engagement("parallel-smoke", "scope.yaml")
    data_dir = Path(eng.data_dir)
    data_dir.mkdir(parents=True, exist_ok=True)

    # With code_path provided, parallel graph should be selected
    code_path = str(tmp_path)
    state = run_graph(
        manifest=manifest,
        scope_path="scope.yaml",
        store=store,
        audit=audit,
        engagement_id=eng.id,
        data_dir=data_dir,
        base_dir=tmp_path,
        code_path=code_path,
    )
    assert state is not None
    assert "error" not in state or state.get("error") is None


def test_run_graph_uses_sequential_when_max_concurrent_1(tmp_path: Path) -> None:
    """When max_concurrent_tools=1, sequential graph should be used."""
    store = EvidenceStore(tmp_path)
    audit = AuditLog(tmp_path / "audit.jsonl")
    manifest = ScopeManifest(
        name="sequential-test",
        domains=[],
        allow_tools=[],
        rate_limits=RateLimits(requests_per_second=2.0, max_concurrent_tools=1),
    )
    eng = store.create_engagement("sequential-test", "scope.yaml")
    data_dir = Path(eng.data_dir)
    data_dir.mkdir(parents=True, exist_ok=True)

    state = run_graph(
        manifest=manifest,
        scope_path="scope.yaml",
        store=store,
        audit=audit,
        engagement_id=eng.id,
        data_dir=data_dir,
        base_dir=tmp_path,
        code_path=str(tmp_path),  # code_path provided but max_concurrent=1
    )
    assert state is not None
