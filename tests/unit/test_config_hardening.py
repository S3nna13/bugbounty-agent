"""Tests for WS9: config hardening, thread-safe singleton, SecretStr keys, ModelRouter protection."""

from __future__ import annotations

import concurrent.futures
import threading
from unittest.mock import patch

import pytest


# ---------------------------------------------------------------------------
# 1. get_settings() is thread-safe (concurrent calls return same instance)
# ---------------------------------------------------------------------------

class TestGetSettingsThreadSafety:
    """M17: get_settings() must be protected by a lock so concurrent callers
    all receive the exact same Settings instance."""

    def test_concurrent_get_settings_returns_same_instance(self) -> None:
        from BUGBOUNTY_AGENT.config import get_settings, reset_settings

        reset_settings()  # start fresh
        results: list = []
        barrier = threading.Barrier(10)

        def _fetch() -> None:
            barrier.wait()  # force all threads to start at the same instant
            results.append(get_settings())

        threads = [threading.Thread(target=_fetch) for _ in range(10)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        # All 10 threads must have received the identical object
        assert len(results) == 10
        assert all(r is results[0] for r in results)

    def test_get_settings_returns_same_object_on_repeated_calls(self) -> None:
        from BUGBOUNTY_AGENT.config import get_settings, reset_settings

        reset_settings()
        a = get_settings()
        b = get_settings()
        assert a is b

    def test_reset_settings_clears_singleton(self) -> None:
        from BUGBOUNTY_AGENT.config import get_settings, reset_settings

        a = get_settings()
        reset_settings()
        b = get_settings()
        assert a is not b


# ---------------------------------------------------------------------------
# 2. censys_api_id is SecretStr
# ---------------------------------------------------------------------------

class TestCensysApiIdSecret:
    """L9: censys_api_id must be a SecretStr, not a plain string."""

    def test_censys_api_id_is_secret_str(self) -> None:
        from BUGBOUNTY_AGENT.config import get_settings, reset_settings

        reset_settings()
        settings = get_settings()
        # Should have get_secret_value method (SecretStr or _FallbackSecret)
        assert hasattr(settings.censys_api_id, "get_secret_value"), (
            "censys_api_id must be a SecretStr (or equivalent) with get_secret_value()"
        )

    def test_censys_api_id_str_does_not_leak_value(self) -> None:
        from BUGBOUNTY_AGENT.config import get_settings, reset_settings

        reset_settings()
        with patch.dict("os.environ", {"CENSYS_API_ID": "super-secret-id"}):
            reset_settings()
            settings = get_settings()
            assert "super-secret-id" not in str(settings.censys_api_id)


# ---------------------------------------------------------------------------
# 3. ModelRouter doesn't expose raw API key in __dict__
# ---------------------------------------------------------------------------

class TestModelRouterKeyProtection:
    """H20: ModelRouter must not store the raw API key as a plain string."""

    def test_no_raw_api_key_in_dict(self) -> None:
        from BUGBOUNTY_AGENT.model_router.router import ModelRouter

        router = ModelRouter(anthropic_api_key="sk-test-secret-key-12345")
        # No value in __dict__ should be the raw key string
        for attr_name, attr_val in router.__dict__.items():
            if isinstance(attr_val, str):
                assert attr_val != "sk-test-secret-key-12345", (
                    f"Raw API key found as plain string in ModelRouter.{attr_name}"
                )

    def test_api_key_not_in_repr(self) -> None:
        from BUGBOUNTY_AGENT.model_router.router import ModelRouter

        router = ModelRouter(anthropic_api_key="sk-test-secret-key-12345")
        assert "sk-test-secret-key-12345" not in repr(router)


# ---------------------------------------------------------------------------
# 4. Observability functions exist and are callable
# ---------------------------------------------------------------------------

class TestObservabilityFunctions:
    """M16: observability helper functions must exist and be callable."""

    def test_record_scope_violation_callable(self) -> None:
        from BUGBOUNTY_AGENT.observability import record_scope_violation

        # Should not raise
        record_scope_violation()

    def test_record_tool_success_callable(self) -> None:
        from BUGBOUNTY_AGENT.observability import record_tool_success

        record_tool_success("nmap")

    def test_record_tool_failure_callable(self) -> None:
        from BUGBOUNTY_AGENT.observability import record_tool_failure

        record_tool_failure("nmap", "TimeoutError")

    def test_record_llm_latency_callable(self) -> None:
        from BUGBOUNTY_AGENT.observability import record_llm_latency

        record_llm_latency("claude-opus-4-6", 1.5)

    def test_record_finding_callable(self) -> None:
        from BUGBOUNTY_AGENT.observability import record_finding

        record_finding(severity="high", tool="nuclei")

    def test_record_evidence_latency_callable(self) -> None:
        from BUGBOUNTY_AGENT.observability import record_evidence_latency

        record_evidence_latency("store", 0.05)


# ---------------------------------------------------------------------------
# 5. Fallback logging respects json_output
# ---------------------------------------------------------------------------

class TestFallbackJsonLogging:
    """L10: when structlog is not installed, json_output=True should produce
    JSON-formatted log output via stdlib logging."""

    def test_fallback_json_formatter_applied(self) -> None:
        """Verify that the fallback configure_logging sets a JSON formatter
        when json_output=True."""
        import importlib
        import logging
        import sys

        # Temporarily remove structlog from sys.modules to trigger fallback
        saved = sys.modules.pop("structlog", None)
        # Also remove cached BUGBOUNTY_AGENT.logging so it re-evaluates
        saved_mod = sys.modules.pop("BUGBOUNTY_AGENT.logging", None)
        try:
            # Block structlog import
            with patch.dict("sys.modules", {"structlog": None}):
                import BUGBOUNTY_AGENT.logging as bl

                importlib.reload(bl)
                bl.configure_logging(json_output=True, level="DEBUG")

                root = logging.getLogger()
                # At least one handler should use a formatter that produces JSON
                json_found = False
                for handler in root.handlers:
                    fmt = handler.formatter
                    if fmt is not None:
                        # Check that the format method produces valid JSON
                        record = logging.LogRecord(
                            name="test", level=logging.INFO, pathname="",
                            lineno=0, msg="hello", args=(), exc_info=None,
                        )
                        output = fmt.format(record)
                        import json as _json

                        try:
                            parsed = _json.loads(output)
                            if "message" in parsed or "msg" in parsed:
                                json_found = True
                        except _json.JSONDecodeError:
                            continue
                if not json_found:
                    pytest.fail(
                        "Fallback configure_logging(json_output=True) did not "
                        "set up a JSON-producing formatter"
                    )
        finally:
            # Restore modules
            if saved is not None:
                sys.modules["structlog"] = saved
            if saved_mod is not None:
                sys.modules["BUGBOUNTY_AGENT.logging"] = saved_mod
            else:
                sys.modules.pop("BUGBOUNTY_AGENT.logging", None)
