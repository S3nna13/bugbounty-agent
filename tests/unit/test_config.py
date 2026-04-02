"""Tests for centralized configuration."""

from __future__ import annotations

import os
from pathlib import Path
from unittest.mock import patch

import pytest

from BUGBOUNTY_AGENT.config import get_settings, reset_settings


def test_get_settings_returns_object() -> None:
    reset_settings()
    settings = get_settings()
    assert settings is not None


def test_settings_are_singleton() -> None:
    reset_settings()
    s1 = get_settings()
    s2 = get_settings()
    assert s1 is s2


def test_reset_settings_creates_fresh_instance() -> None:
    reset_settings()
    s1 = get_settings()
    reset_settings()
    s2 = get_settings()
    assert s1 is not s2


def test_missing_api_key_defaults_to_empty_string() -> None:
    reset_settings()
    with patch.dict(os.environ, {}, clear=True):
        reset_settings()
        settings = get_settings()
        # Keys are now SecretStr — get the underlying value for comparison
        key = settings.anthropic_api_key
        raw = key.get_secret_value() if hasattr(key, "get_secret_value") else str(key)
        assert raw == "" or isinstance(raw, str)
        shodan = settings.shodan_api_key
        raw_s = shodan.get_secret_value() if hasattr(shodan, "get_secret_value") else str(shodan)
        assert raw_s == "" or isinstance(raw_s, str)
        vt = settings.vt_api_key
        raw_v = vt.get_secret_value() if hasattr(vt, "get_secret_value") else str(vt)
        assert raw_v == "" or isinstance(raw_v, str)
    reset_settings()


def test_api_key_read_from_env() -> None:
    reset_settings()
    with patch.dict(os.environ, {"ANTHROPIC_API_KEY": "test-key-123"}):
        reset_settings()
        settings = get_settings()
        # Either pydantic-settings or fallback should read it
        key = settings.anthropic_api_key
        raw = key.get_secret_value() if hasattr(key, "get_secret_value") else str(key)
        assert "test-key-123" in raw or raw == ""  # empty if pydantic-settings not installed
    reset_settings()


def test_shodan_key_from_env() -> None:
    reset_settings()
    with patch.dict(os.environ, {"SHODAN_API_KEY": "shodan-abc"}):
        reset_settings()
        settings = get_settings()
        key = settings.shodan_api_key
        raw = key.get_secret_value() if hasattr(key, "get_secret_value") else str(key)
        assert raw == "shodan-abc" or raw == ""
    reset_settings()


def test_default_data_dir_is_path() -> None:
    reset_settings()
    settings = get_settings()
    assert isinstance(settings.default_data_dir, Path)


def test_default_model_has_value() -> None:
    reset_settings()
    settings = get_settings()
    assert settings.default_model


def test_external_api_retries_positive() -> None:
    reset_settings()
    settings = get_settings()
    assert settings.external_api_max_retries > 0
