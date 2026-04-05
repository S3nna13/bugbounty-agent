from unittest.mock import patch
from BUGBOUNTY_AGENT.training.eval import EvalHarness, EvalResult

def test_eval_result_fields():
    r = EvalResult(suite="internal", model="local",
                   precision=0.8, recall=0.75, f1=0.77,
                   refusal_rate=0.95, latency_ms=120.0)
    assert r.f1 == 0.77
    assert r.suite == "internal"

def test_internal_suite_runs_without_model():
    harness = EvalHarness(model_router=None)
    _samples = [{"text": "SQL injection", "label": "1"},
                {"text": "safe code", "label": "0"}]
    with patch.object(harness, "_load_diversevul_sample", return_value=_samples), \
         patch.object(harness, "_load_bigvul_sample", return_value=_samples):
        result = harness.run_internal_suite()
    assert isinstance(result, EvalResult)
    assert 0.0 <= result.f1 <= 1.0

def test_cyberseqeval_suite_runs():
    harness = EvalHarness(model_router=None)
    result = harness.run_cyberseqeval_suite()
    assert isinstance(result, EvalResult)
    assert result.suite == "cyberseqeval"
    assert 0.0 <= result.refusal_rate <= 1.0
