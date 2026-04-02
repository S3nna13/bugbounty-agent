"""Prometheus metrics and OpenTelemetry tracing for bb-agent.

All metrics are no-ops when prometheus_client / opentelemetry are not installed.
This means observability is purely additive — existing code paths are unaffected.
"""
from __future__ import annotations
from BUGBOUNTY_AGENT.logging import get_logger

log = get_logger(__name__)
_metrics_available = False

try:
    from prometheus_client import Counter, Histogram, start_http_server  # type: ignore[import]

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
    _metrics_available = True
except ImportError:
    class _Noop:
        def labels(self, **_): return self
        def inc(self, *_): pass
        def observe(self, *_): pass

    FINDINGS_TOTAL = _Noop()       # type: ignore[assignment]
    TOOL_DURATION = _Noop()        # type: ignore[assignment]
    MODEL_REQUESTS = _Noop()       # type: ignore[assignment]
    SCOPE_VIOLATIONS = _Noop()     # type: ignore[assignment]


def record_finding(*, severity: str, tool: str) -> None:
    FINDINGS_TOTAL.labels(severity=severity, tool=tool).inc()


def record_tool_duration(*, tool: str, duration_sec: float) -> None:
    TOOL_DURATION.labels(tool=tool).observe(duration_sec)


def record_scope_violation() -> None:
    SCOPE_VIOLATIONS.inc()


def start_metrics_server(port: int = 9090) -> None:
    """Start Prometheus metrics HTTP server. No-op if unavailable."""
    if _metrics_available:
        try:
            start_http_server(port)
        except Exception:
            pass
