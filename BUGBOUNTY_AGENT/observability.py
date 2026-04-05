"""Prometheus metrics and OpenTelemetry tracing for bb-agent.

All metrics are no-ops when prometheus_client / opentelemetry are not installed.
This means observability is purely additive — existing code paths are unaffected.
"""
from __future__ import annotations

from BUGBOUNTY_AGENT.logging import get_logger

log = get_logger(__name__)
_metrics_available = False

try:
    from prometheus_client import (  # type: ignore[import]
        Counter,
        Gauge,
        Histogram,
        start_http_server,
    )

    FINDINGS_TOTAL = Counter(
        "bb_findings_total", "Total findings by severity and tool",
        ["severity", "tool"]
    )
    TOOL_DURATION = Histogram(
        "bb_tool_duration_seconds", "Tool execution duration",
        ["tool"], buckets=[1, 5, 15, 30, 60, 120, 300, 600]
    )
    MODEL_REQUESTS = Counter(
        "bb_model_requests_total", "LLM requests",
        ["model", "outcome"]
    )
    SCOPE_VIOLATIONS = Counter(
        "bb_scope_violations_total", "Policy scope violations blocked"
    )
    TOOL_SUCCESS = Counter(
        "bb_tool_success_total", "Successful tool executions",
        ["tool"]
    )
    TOOL_FAILURE = Counter(
        "bb_tool_failure_total", "Failed tool executions",
        ["tool", "error_type"]
    )
    LLM_REQUEST_LATENCY = Histogram(
        "bb_llm_request_duration_seconds", "LLM request latency",
        ["model"], buckets=[0.5, 1.0, 2.0, 5.0, 10.0, 30.0, 60.0]
    )
    EVIDENCE_STORE_LATENCY = Histogram(
        "bb_evidence_store_duration_seconds", "Evidence store operation latency",
        ["operation"]
    )
    ENGAGEMENTS_ACTIVE = Gauge(
        "bb_engagements_active", "Currently active engagements"
    )
    _metrics_available = True
except ImportError:
    class _Noop:
        def labels(self, **_):
            return self

        def inc(self, *_):
            pass

        def observe(self, *_):
            pass

        def set(self, *_):
            pass

    FINDINGS_TOTAL = _Noop()       # type: ignore[assignment]
    TOOL_DURATION = _Noop()        # type: ignore[assignment]
    MODEL_REQUESTS = _Noop()       # type: ignore[assignment]
    SCOPE_VIOLATIONS = _Noop()     # type: ignore[assignment]
    TOOL_SUCCESS = _Noop()         # type: ignore[assignment]
    TOOL_FAILURE = _Noop()         # type: ignore[assignment]
    LLM_REQUEST_LATENCY = _Noop()  # type: ignore[assignment]
    EVIDENCE_STORE_LATENCY = _Noop()  # type: ignore[assignment]
    ENGAGEMENTS_ACTIVE = _Noop()   # type: ignore[assignment]


def record_finding(*, severity: str, tool: str) -> None:
    FINDINGS_TOTAL.labels(severity=severity, tool=tool).inc()


def record_tool_duration(*, tool: str, duration_sec: float) -> None:
    TOOL_DURATION.labels(tool=tool).observe(duration_sec)


def record_scope_violation() -> None:
    SCOPE_VIOLATIONS.inc()


def record_tool_success(tool: str) -> None:
    TOOL_SUCCESS.labels(tool=tool).inc()


def record_tool_failure(tool: str, error_type: str) -> None:
    TOOL_FAILURE.labels(tool=tool, error_type=error_type).inc()


def record_llm_latency(model: str, duration: float) -> None:
    LLM_REQUEST_LATENCY.labels(model=model).observe(duration)


def record_evidence_latency(operation: str, duration: float) -> None:
    EVIDENCE_STORE_LATENCY.labels(operation=operation).observe(duration)


def set_active_engagements(count: int) -> None:
    ENGAGEMENTS_ACTIVE.set(count)


def start_metrics_server(port: int = 9090) -> None:
    """Start Prometheus metrics HTTP server. No-op if unavailable."""
    if _metrics_available:
        try:
            start_http_server(port)
        except Exception as exc:
            log.warning("metrics_server_start_failed", error=str(exc), port=port)
