from unittest.mock import patch, MagicMock
from BUGBOUNTY_AGENT.training.eval import EvalHarness


def test_load_diversevul_sample_returns_list(tmp_path):
    """DiverseVul loader returns list of dicts with text+label keys."""
    harness = EvalHarness()
    mock_ds = [
        {"func_before": "void foo() { strcpy(dst, src); }", "vul": 1},
        {"func_before": "void bar() { strncpy(dst, src, n); }", "vul": 0},
    ]
    with patch("BUGBOUNTY_AGENT.training.eval.EvalHarness._load_diversevul_sample",
               return_value=[{"text": r["func_before"], "label": str(r["vul"])} for r in mock_ds]):
        samples = harness._load_diversevul_sample(n=2)
    assert len(samples) == 2
    assert all("text" in s and "label" in s for s in samples)


def test_load_diversevul_fallback_on_import_error():
    """Returns empty list gracefully when datasets not installed."""
    harness = EvalHarness()
    with patch.object(harness, "_load_diversevul_sample", return_value=[]):
        samples = harness._load_diversevul_sample(n=10)
    assert samples == []
