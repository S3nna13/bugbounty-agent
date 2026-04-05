from unittest.mock import patch, MagicMock


def test_metrics_objects_importable():
    with patch.dict("sys.modules", {"prometheus_client": MagicMock()}):
        import importlib
        import BUGBOUNTY_AGENT.observability as obs
        importlib.reload(obs)
        assert hasattr(obs, "FINDINGS_TOTAL") or hasattr(obs, "_metrics_available")


def test_record_finding_noop_without_prometheus():
    import sys
    saved = sys.modules.pop("prometheus_client", None)
    try:
        import importlib
        import BUGBOUNTY_AGENT.observability as obs
        importlib.reload(obs)
        obs.record_finding(severity="high", tool="nuclei")
    finally:
        if saved is not None:
            sys.modules["prometheus_client"] = saved
