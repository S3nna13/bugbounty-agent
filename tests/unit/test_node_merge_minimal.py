from BUGBOUNTY_AGENT.orchestrator.graph import node_merge


def test_node_merge_returns_only_steps():
    """node_merge must return only steps key, not full state."""
    state = {
        "scope_path": "/tmp/scope.yaml",
        "engagement_id": "eng-1",
        "data_dir": "/tmp/data",
        "code_path": None,
        "steps": ["recon_ok", "sast_ok"],
    }
    result = node_merge(state)
    assert "steps" in result
    assert result["steps"] == ["recon_ok", "sast_ok"]
    assert "scope_path" not in result
    assert "engagement_id" not in result
    assert "data_dir" not in result


def test_node_merge_empty_steps():
    """node_merge handles missing/empty steps gracefully."""
    result = node_merge({})
    assert result == {"steps": []}

    result2 = node_merge({"steps": []})
    assert result2 == {"steps": []}
