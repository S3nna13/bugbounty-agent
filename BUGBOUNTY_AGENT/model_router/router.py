from __future__ import annotations
from BUGBOUNTY_AGENT.model_router.ollama import OllamaClient
from BUGBOUNTY_AGENT.logging import get_logger

log = get_logger(__name__)

class ModelRouter:
    def __init__(self, *, ollama_base_url: str = "http://localhost:11434",
                 anthropic_api_key: str = "", model: str = "claude-opus-4-6",
                 ollama_model: str = "llama3") -> None:
        self._ollama = OllamaClient(base_url=ollama_base_url, model=ollama_model)
        self._api_key = anthropic_api_key
        self._model = model

    def complete(self, prompt: str, system: str = "") -> str:
        if self._ollama.is_available():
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
            client = anthropic.Anthropic(api_key=self._api_key)
            kwargs: dict = {"model": self._model, "max_tokens": 2048,
                            "messages": [{"role": "user", "content": prompt}]}
            if system:
                kwargs["system"] = system
            resp = client.messages.create(**kwargs)
            log.info("model_router_used_claude", model=self._model)
            return resp.content[0].text
        except Exception as e:
            raise RuntimeError(f"Claude API error ({type(e).__name__}): {e}") from e
