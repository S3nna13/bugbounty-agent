from BUGBOUNTY_AGENT.rag.retrieve import _EMBED_MODEL

def test_embed_model_is_nomic():
    assert "nomic" in _EMBED_MODEL.lower()
