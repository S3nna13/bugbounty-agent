from unittest.mock import patch
from BUGBOUNTY_AGENT.ml.triage import extract_security_entities, _NER_MODEL

def test_ner_model_is_securemodern():
    assert "SecureModernBERT" in _NER_MODEL or "attack-vector" in _NER_MODEL

def test_extract_entities_returns_dict_on_import_error():
    with patch("BUGBOUNTY_AGENT.ml.triage._get_ner_pipeline", side_effect=ImportError("no transformers")):
        result = extract_security_entities("SQL injection found in login form CVE-2023-1234")
    assert isinstance(result, dict)
