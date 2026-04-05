from BUGBOUNTY_AGENT.rag.retrieve import _DEFAULT_EMBED_MODEL


def test_embed_model_default():
    """Verify the default embedding model is set to a known sentence-transformer."""
    assert _DEFAULT_EMBED_MODEL == "multi-qa-mpnet-base-dot-v1"
