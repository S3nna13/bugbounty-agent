"""Structured logging configuration for bb-agent.

Uses structlog for consistent, machine-parseable logs across all modules.
The AuditLog (policy/audit.py) is kept separate — it is the tamper-evident
security record, not an operational log. This module is for observability.

Usage:
    from BUGBOUNTY_AGENT.logging import get_logger
    log = get_logger(__name__)
    log.info("recon_started", domain="example.com", engagement_id=eid)

Configure once at CLI startup:
    from BUGBOUNTY_AGENT.logging import configure_logging
    configure_logging(json_output=False)  # human-readable for terminal
    configure_logging(json_output=True)   # JSON for Docker/production
"""

from __future__ import annotations

from typing import Any

try:
    import structlog

    def configure_logging(
        *,
        json_output: bool = False,
        level: str = "INFO",
    ) -> None:
        """Configure structlog for the application.

        Args:
            json_output: True for JSON (production/Docker), False for colored console.
            level: Log level string (DEBUG, INFO, WARNING, ERROR).
        """
        import logging

        logging.basicConfig(
            format="%(message)s",
            level=getattr(logging, level.upper(), logging.INFO),
        )

        processors: list[Any] = [
            structlog.contextvars.merge_contextvars,
            structlog.processors.add_log_level,
            structlog.processors.TimeStamper(fmt="iso"),
            structlog.processors.StackInfoRenderer(),
            structlog.processors.ExceptionRenderer(),
        ]

        if json_output:
            processors.append(structlog.processors.JSONRenderer())
        else:
            processors.append(structlog.dev.ConsoleRenderer(colors=True))

        structlog.configure(
            processors=processors,
            wrapper_class=structlog.make_filtering_bound_logger(
                getattr(logging, level.upper(), logging.INFO)
            ),
            context_class=dict,
            logger_factory=structlog.PrintLoggerFactory(),
            cache_logger_on_first_use=True,
        )

    def get_logger(name: str) -> Any:
        """Return a structlog BoundLogger bound to the given name."""
        return structlog.get_logger(name)

    def bind_engagement_context(engagement_id: str, name: str = "") -> None:
        """Bind engagement context vars so all subsequent logs include engagement_id."""
        structlog.contextvars.bind_contextvars(engagement_id=engagement_id, engagement_name=name)

    def clear_engagement_context() -> None:
        """Clear bound context vars (call at engagement end)."""
        structlog.contextvars.clear_contextvars()

except ImportError:
    # structlog not installed — provide no-op fallbacks
    import json as _json
    import logging as _logging

    class _JsonFormatter(_logging.Formatter):
        """Minimal JSON formatter for the stdlib logging fallback path."""

        def format(self, record: _logging.LogRecord) -> str:
            log_entry = {
                "timestamp": self.formatTime(record, self.datefmt),
                "level": record.levelname,
                "logger": record.name,
                "message": record.getMessage(),
            }
            if record.exc_info and record.exc_info[1] is not None:
                log_entry["exception"] = self.formatException(record.exc_info)
            return _json.dumps(log_entry)

    def configure_logging(*, json_output: bool = False, level: str = "INFO") -> None:  # type: ignore[misc]
        log_level = getattr(_logging, level.upper(), _logging.INFO)
        root = _logging.getLogger()
        root.setLevel(log_level)
        if not root.handlers:
            handler = _logging.StreamHandler()
            root.addHandler(handler)
        if json_output:
            formatter = _JsonFormatter()
            for handler in root.handlers:
                handler.setFormatter(formatter)
        else:
            _logging.basicConfig(level=log_level)

    def get_logger(name: str) -> Any:  # type: ignore[misc]
        return _logging.getLogger(name)

    def bind_engagement_context(engagement_id: str, name: str = "") -> None:  # type: ignore[misc]
        pass

    def clear_engagement_context() -> None:  # type: ignore[misc]
        pass
