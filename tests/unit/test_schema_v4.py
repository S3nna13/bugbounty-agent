from BUGBOUNTY_AGENT.policy.schema import ScopeManifest, RateLimits
from BUGBOUNTY_AGENT.config import Settings

def test_scope_manifest_autonomous_fields():
    m = ScopeManifest(name="test", domains=[], allow_tools=[],
                      rate_limits=RateLimits())
    assert m.autonomous_mode is False
    assert m.time_budget_sec == 3600
    assert m.max_agent_iterations == 50
    assert m.allow_poc_generation is False
    assert m.platform is None
    assert m.program_handle is None

def test_settings_platform_tokens():
    s = Settings()
    assert hasattr(s, "hackerone_api_token")
    assert hasattr(s, "bugcrowd_api_key")
    assert hasattr(s, "intigriti_client_secret")
    assert hasattr(s, "yeswehack_token")
    assert hasattr(s, "ollama_base_url")
    assert hasattr(s, "hf_token")
    assert hasattr(s, "finetune_base_model")
    assert hasattr(s, "training_sample_threshold")
