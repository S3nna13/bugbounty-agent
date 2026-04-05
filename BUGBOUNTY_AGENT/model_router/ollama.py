from __future__ import annotations


class OllamaClient:
    def __init__(self, base_url: str = "http://localhost:11434",
                 model: str = "llama3") -> None:
        self._base_url = base_url
        self._model = model

    def complete(self, prompt: str, system: str = "") -> str:
        try:
            import httpx
            payload: dict = {"model": self._model,
                             "messages": [{"role": "user", "content": prompt}],
                             "stream": False}
            if system:
                payload["messages"].insert(0, {"role": "system", "content": system})
            r = httpx.post(f"{self._base_url}/api/chat",
                           json=payload, timeout=120)
            r.raise_for_status()
            return r.json()["message"]["content"]
        except Exception as e:
            raise RuntimeError(f"Ollama error ({type(e).__name__}): {e}") from e

    def is_available(self) -> bool:
        try:
            import httpx
            r = httpx.get(f"{self._base_url}/api/tags", timeout=5)
            return r.status_code == 200
        except Exception:
            return False
