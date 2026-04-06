from __future__ import annotations

import threading
import time
from collections.abc import Callable

from BUGBOUNTY_AGENT.logging import get_logger
from BUGBOUNTY_AGENT.model_router.ollama import OllamaClient

log = get_logger(__name__)

# Module-level Ollama availability cache with TTL
_ollama_available: bool | None = None
_ollama_checked_at: float = 0.0
_OLLAMA_CHECK_TTL = 30.0  # seconds
_ollama_lock = threading.Lock()


def _check_ollama_available(url: str) -> bool:
    """Check Ollama availability with a cached TTL to avoid repeated network calls."""
    global _ollama_available, _ollama_checked_at
    now = time.monotonic()
    with _ollama_lock:
        if _ollama_available is not None and (now - _ollama_checked_at) < _OLLAMA_CHECK_TTL:
            return _ollama_available
    # Check outside lock (network call)
    try:
        import httpx
        r = httpx.get(f"{url}/api/tags", timeout=2)
        available = r.status_code == 200
    except Exception:
        available = False
    with _ollama_lock:
        _ollama_available = available
        _ollama_checked_at = time.monotonic()
    return available


class ModelRouter:
    def __init__(self, *, ollama_base_url: str = "http://localhost:11434",
                 anthropic_api_key: str | Callable[[], str] = "",
                 model: str = "claude-opus-4-6",
                 ollama_model: str = "llama3") -> None:
        self._ollama = OllamaClient(base_url=ollama_base_url, model=ollama_model)
        self._ollama_base_url = ollama_base_url
        # Store a callable that returns the key at call time, never a raw string.
        if callable(anthropic_api_key):
            self._api_key_getter: Callable[[], str] = anthropic_api_key
        else:
            # Wrap the string in a closure so it is not stored as a plain attribute.
            _key = anthropic_api_key
            self._api_key_getter = lambda: _key  # noqa: E731
        self._model = model

    def complete(self, prompt: str, system: str = "") -> str:
        """Complete a prompt with retry and exponential backoff (3 attempts)."""
        for attempt in range(3):
            try:
                return self._do_complete(prompt, system=system)
            except Exception as exc:
                if attempt == 2:
                    raise
                wait = 2 ** attempt
                log.warning(
                    "model_router_retry attempt=%d wait=%ds error=%s",
                    attempt + 1, wait, exc,
                )
                time.sleep(wait)
        # unreachable, but satisfies type checker
        raise RuntimeError("retry loop exhausted")  # pragma: no cover

    def _do_complete(self, prompt: str, system: str = "") -> str:
        """Single attempt at completion — tries Ollama, then Claude."""
        if _check_ollama_available(self._ollama_base_url):
            try:
                result = self._ollama.complete(prompt, system=system)
                log.info("model_router_used_ollama")
                return result
            except Exception as e:
                log.warning("model_router_ollama_failed", error=str(e))
        return self._claude_complete(prompt, system)

    def _claude_complete(self, prompt: str, system: str) -> str:
        try:
            import anthropic
            client = anthropic.Anthropic(api_key=self._api_key_getter())
            kwargs: dict = {"model": self._model, "max_tokens": 2048,
                            "messages": [{"role": "user", "content": prompt}]}
            if system:
                kwargs["system"] = system
            resp = client.messages.create(**kwargs)
            log.info("model_router_used_claude", model=self._model)
            return resp.content[0].text
        except Exception as e:
            raise RuntimeError(f"Claude API error ({type(e).__name__}): {e}") from e
