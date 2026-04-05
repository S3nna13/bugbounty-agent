from unittest.mock import patch, MagicMock
from BUGBOUNTY_AGENT.model_router.router import ModelRouter

def test_falls_back_to_claude_when_ollama_unavailable():
    router = ModelRouter(ollama_base_url="http://localhost:99999",
                         anthropic_api_key="test-key", model="claude-haiku-4-5-20251001")
    mock_client = MagicMock()
    mock_resp = MagicMock()
    mock_resp.content = [MagicMock(text="Claude says hello")]
    mock_client.messages.create.return_value = mock_resp
    with patch("BUGBOUNTY_AGENT.model_router.router._check_ollama_available", return_value=False):
        with patch("anthropic.Anthropic", return_value=mock_client):
            result = router.complete("Say hello", system="You are helpful.")
    assert "hello" in result.lower()

def test_uses_ollama_when_available():
    router = ModelRouter(ollama_base_url="http://localhost:11434",
                         anthropic_api_key="", model="llama3")
    with patch("BUGBOUNTY_AGENT.model_router.router._check_ollama_available", return_value=True):
        with patch.object(router._ollama, "complete", return_value="Ollama says hello"):
            result = router.complete("Say hello")
    assert "hello" in result.lower()
