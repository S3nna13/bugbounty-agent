"""Centralized configuration via pydantic-settings.

Reads from environment variables and optional .env file.
All API keys and secrets are handled here — never scattered across modules.

Usage:
    from BUGBOUNTY_AGENT.config import get_settings
    settings = get_settings()
    api_key = settings.anthropic_api_key
"""

from __future__ import annotations

import threading
from pathlib import Path

try:
    from pydantic import Field, SecretStr
    from pydantic_settings import BaseSettings, SettingsConfigDict  # type: ignore[import]

    class Settings(BaseSettings):
        """Application settings loaded from environment variables and .env file."""

        model_config = SettingsConfigDict(
            env_file=".env",
            env_file_encoding="utf-8",
            extra="ignore",
        )

        # LLM settings
        anthropic_api_key: SecretStr = Field(default=SecretStr(""), description="Anthropic API key")
        default_model: str = Field(
            default="claude-opus-4-6", description="Default Claude model ID"
        )

        # Threat intelligence APIs
        shodan_api_key: SecretStr = Field(default=SecretStr(""), description="Shodan API key")
        vt_api_key: SecretStr = Field(default=SecretStr(""), description="VirusTotal API key")
        censys_api_id: SecretStr = Field(default=SecretStr(""), description="Censys API ID")
        censys_api_secret: SecretStr = Field(default=SecretStr(""), description="Censys API secret")
        abuseipdb_api_key: SecretStr = Field(default=SecretStr(""), description="AbuseIPDB API key")

        # ZAP dynamic scanning
        zap_proxy: str = Field(
            default="", description="ZAP proxy URL (e.g., http://127.0.0.1:8080)"
        )
        zap_api_key: SecretStr = Field(default=SecretStr(""), description="ZAP API key")

        # Storage
        default_data_dir: Path = Field(
            default=Path(".bb_agent_data"), description="Default evidence storage root"
        )

        # Retry settings for external API calls
        external_api_max_retries: int = Field(
            default=3, description="Max retries for external API calls"
        )
        external_api_backoff_base: float = Field(
            default=2.0, description="Exponential backoff base (seconds)"
        )

        # Logging
        log_level: str = Field(default="INFO", description="Log level")
        log_format: str = Field(
            default="console",
            description="Log format: 'console' (human-readable) or 'json' (structured)",
        )

        # Bug bounty platform API tokens
        hackerone_api_token: SecretStr = Field(default=SecretStr(""), description="HackerOne API token")
        bugcrowd_api_key: SecretStr = Field(default=SecretStr(""), description="Bugcrowd API key")
        intigriti_client_id: str = Field(default="", description="Intigriti OAuth client ID")
        intigriti_client_secret: SecretStr = Field(default=SecretStr(""), description="Intigriti client secret")
        yeswehack_token: SecretStr = Field(default=SecretStr(""), description="YesWeHack token")

        # Observability
        metrics_port: int = Field(default=9090, description="Prometheus metrics HTTP port (0=disabled)")
        otlp_endpoint: str = Field(default="", description="OpenTelemetry OTLP gRPC endpoint")

        # Webhook notifications
        slack_webhook_url: str = Field(default="", description="Slack webhook URL for notifications")
        discord_webhook_url: str = Field(default="", description="Discord webhook URL for notifications")

        # Local LLM / fine-tuning settings
        ollama_base_url: str = Field(default="http://localhost:11434", description="Ollama base URL")
        hf_token: SecretStr = Field(default=SecretStr(""), description="HuggingFace token")
        finetune_base_model: str = Field(default="Qwen/Qwen2.5-Coder-7B-Instruct", description="Base model for fine-tuning")
        training_sample_threshold: int = Field(default=500, description="Minimum samples before fine-tuning")

        def validate_for_chat(self) -> None:
            """Raise if required keys for chat mode are missing."""
            if not self.anthropic_api_key.get_secret_value():
                raise ValueError(
                    "ANTHROPIC_API_KEY is not set. Export it or add to .env file."
                )

except ImportError:
    # pydantic-settings not installed — provide a minimal fallback
    import os

    class _FallbackSecret:
        """Minimal SecretStr stand-in for the fallback Settings class."""

        def __init__(self, value: str) -> None:
            self._value = value

        def get_secret_value(self) -> str:
            return self._value

        def __repr__(self) -> str:
            return "SecretStr('**********')" if self._value else "SecretStr('')"

        def __str__(self) -> str:
            return "**********" if self._value else ""

        def __bool__(self) -> bool:
            return bool(self._value)

    class Settings:  # type: ignore[no-redef]
        """Fallback settings using os.environ directly."""

        _SECRET_FIELDS = frozenset({
            "anthropic_api_key", "shodan_api_key", "vt_api_key", "censys_api_id",
            "censys_api_secret", "abuseipdb_api_key", "zap_api_key",
            "hackerone_api_token", "bugcrowd_api_key",
            "intigriti_client_secret", "yeswehack_token", "hf_token",
        })

        def __init__(self) -> None:
            self.anthropic_api_key = _FallbackSecret(os.environ.get("ANTHROPIC_API_KEY", ""))
            self.default_model = os.environ.get("DEFAULT_MODEL", "claude-opus-4-6")
            self.shodan_api_key = _FallbackSecret(os.environ.get("SHODAN_API_KEY", ""))
            self.vt_api_key = _FallbackSecret(os.environ.get("VT_API_KEY", ""))
            self.censys_api_id = _FallbackSecret(os.environ.get("CENSYS_API_ID", ""))
            self.censys_api_secret = _FallbackSecret(os.environ.get("CENSYS_API_SECRET", ""))
            self.abuseipdb_api_key = _FallbackSecret(os.environ.get("ABUSEIPDB_API_KEY", ""))
            self.zap_proxy = os.environ.get("ZAP_PROXY", "")
            self.zap_api_key = _FallbackSecret(os.environ.get("ZAP_API_KEY", ""))
            self.default_data_dir = Path(os.environ.get("BB_DATA_DIR", ".bb_agent_data"))
            self.external_api_max_retries = int(os.environ.get("EXTERNAL_API_MAX_RETRIES", "3"))
            self.external_api_backoff_base = float(os.environ.get("EXTERNAL_API_BACKOFF_BASE", "2.0"))
            self.log_level = os.environ.get("LOG_LEVEL", "INFO")
            self.log_format = os.environ.get("LOG_FORMAT", "console")
            self.hackerone_api_token = _FallbackSecret(os.environ.get("HACKERONE_API_TOKEN", ""))
            self.bugcrowd_api_key = _FallbackSecret(os.environ.get("BUGCROWD_API_KEY", ""))
            self.intigriti_client_id = os.environ.get("INTIGRITI_CLIENT_ID", "")
            self.intigriti_client_secret = _FallbackSecret(os.environ.get("INTIGRITI_CLIENT_SECRET", ""))
            self.yeswehack_token = _FallbackSecret(os.environ.get("YESWEHACK_TOKEN", ""))
            self.metrics_port = int(os.environ.get("METRICS_PORT", "9090"))
            self.otlp_endpoint = os.environ.get("OTLP_ENDPOINT", "")
            self.slack_webhook_url = os.environ.get("SLACK_WEBHOOK_URL", "")
            self.discord_webhook_url = os.environ.get("DISCORD_WEBHOOK_URL", "")
            self.ollama_base_url = os.environ.get("OLLAMA_BASE_URL", "http://localhost:11434")
            self.hf_token = _FallbackSecret(os.environ.get("HF_TOKEN", ""))
            self.finetune_base_model = os.environ.get("FINETUNE_BASE_MODEL", "Qwen/Qwen2.5-Coder-7B-Instruct")
            self.training_sample_threshold = int(os.environ.get("TRAINING_SAMPLE_THRESHOLD", "500"))

        def __repr__(self) -> str:
            safe = {k: ("***" if k in self._SECRET_FIELDS else v) for k, v in self.__dict__.items()}
            return f"Settings({safe})"

        def validate_for_chat(self) -> None:
            """Raise if required keys for chat mode are missing."""
            if not self.anthropic_api_key.get_secret_value():
                raise ValueError(
                    "ANTHROPIC_API_KEY is not set. Export it or add to .env file."
                )


_settings: Settings | None = None
_settings_lock = threading.Lock()


def get_settings() -> Settings:
    """Return the singleton Settings instance (lazy initialization, thread-safe)."""
    global _settings
    if _settings is not None:
        return _settings
    with _settings_lock:
        if _settings is None:
            _settings = Settings()
        return _settings


def reset_settings() -> None:
    """Reset the singleton — used in tests to pick up new env vars."""
    global _settings
    with _settings_lock:
        _settings = None
