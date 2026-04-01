from pathlib import Path
from unittest.mock import patch, MagicMock
from BUGBOUNTY_AGENT.training.finetune import FineTuner

def test_finetune_skips_without_hf_token(tmp_path: Path):
    ft = FineTuner(hf_token="", base_model="Qwen/Qwen2.5-Coder-7B-Instruct")
    result = ft.launch(tmp_path / "train.jsonl", hub_repo="user/model")
    assert result is None

def test_finetune_launches_job(tmp_path: Path):
    train_file = tmp_path / "train.jsonl"
    train_file.write_text('{"text": "XSS vuln", "label": "accepted"}\n')
    ft = FineTuner(hf_token="fake-token", base_model="Qwen/Qwen2.5-Coder-7B-Instruct")
    mock_api = MagicMock()
    mock_api.upload_file.return_value = MagicMock(rfilename="train.jsonl")
    mock_api.create_repo.return_value = MagicMock()
    with patch("huggingface_hub.HfApi", return_value=mock_api):
        with patch("BUGBOUNTY_AGENT.training.finetune._launch_hf_job", return_value="job-123"):
            result = ft.launch(train_file, hub_repo="user/bb-triage")
    assert result == "job-123"
