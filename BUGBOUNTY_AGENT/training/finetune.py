from __future__ import annotations

import subprocess
import sys
from pathlib import Path
from typing import Any

from BUGBOUNTY_AGENT.logging import get_logger

log = get_logger(__name__)

_TRAIN_SCRIPT = Path(__file__).parent / "train.py"


def _launch_hf_job(api: Any, dataset_repo: str, base_model: str, hub_repo: str) -> str:
    """Launch QLoRA fine-tuning via HuggingFace Jobs API."""
    try:
        job = api.create_job(
            docker_image="huggingface/trl-latest",
            command=[
                "python", str(_TRAIN_SCRIPT),
                "--base-model", base_model,
                "--dataset-repo", dataset_repo,
                "--hub-repo", hub_repo,
            ],
            environment={
                "HF_TOKEN": {"secret": "HF_TOKEN"},
            },
        )
        return job.id
    except Exception as e:
        log.error("finetune_job_launch_failed", error=str(e))
        return f"error:{e}"


class FineTuner:
    def __init__(self, *, hf_token: str = "",
                 base_model: str = "Qwen/Qwen2.5-Coder-7B-Instruct") -> None:
        self._token = hf_token
        self._base_model = base_model

    def launch(self, train_jsonl: Path, *, hub_repo: str) -> str | None:
        if not self._token:
            log.warning("finetune_skip_no_hf_token")
            return None
        try:
            import huggingface_hub  # noqa: F401
            api = huggingface_hub.HfApi(token=self._token)
            dataset_repo = hub_repo + "-dataset"
            api.create_repo(dataset_repo, repo_type="dataset", exist_ok=True, private=True)
            api.upload_file(path_or_fileobj=str(train_jsonl),
                            path_in_repo="train.jsonl", repo_id=dataset_repo,
                            repo_type="dataset")
            job_id = _launch_hf_job(api, dataset_repo, self._base_model, hub_repo)
            log.info("finetune_job_launched", job_id=job_id, hub_repo=hub_repo)
            return job_id
        except ImportError:
            log.warning("finetune_skip_huggingface_hub_not_installed")
            return None
        except Exception as e:
            log.error("finetune_error", error=str(e))
            return None

    def launch_local(self, train_jsonl: Path, *, hub_repo: str,
                     dataset_repo: str) -> subprocess.CompletedProcess:
        """Run training locally via subprocess (useful for dev/testing)."""
        cmd = [
            sys.executable, str(_TRAIN_SCRIPT),
            "--base-model", self._base_model,
            "--dataset-repo", dataset_repo,
            "--hub-repo", hub_repo,
            "--local-dataset", str(train_jsonl),
        ]
        # Build a clean env that excludes sensitive tokens from logs/child env
        import os
        clean_env = {
            k: v for k, v in os.environ.items()
            if k not in ("HF_TOKEN", "HUGGING_FACE_HUB_TOKEN")
        }
        log.info("finetune_local_start", cmd=cmd)
        return subprocess.run(cmd, check=True, env=clean_env)
