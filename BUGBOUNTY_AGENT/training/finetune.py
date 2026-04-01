from __future__ import annotations
from pathlib import Path
from BUGBOUNTY_AGENT.logging import get_logger

log = get_logger(__name__)

def _launch_hf_job(api, dataset_repo: str, base_model: str, hub_repo: str) -> str:
    """Launch QLoRA fine-tuning via HuggingFace Jobs API."""
    try:
        # Build the training script inline — avoids needing a separate file in the repo
        train_script = f"""
from datasets import load_dataset
from trl import SFTTrainer, SFTConfig
from transformers import AutoModelForCausalLM, AutoTokenizer
from peft import LoraConfig
model = AutoModelForCausalLM.from_pretrained("{base_model}", load_in_4bit=True)
tokenizer = AutoTokenizer.from_pretrained("{base_model}")
dataset = load_dataset("{dataset_repo}", split="train")
trainer = SFTTrainer(
    model=model, tokenizer=tokenizer, train_dataset=dataset,
    args=SFTConfig(output_dir="./output", num_train_epochs=3,
                   per_device_train_batch_size=4, fp16=True),
    peft_config=LoraConfig(r=16, lora_alpha=32, target_modules="all-linear"),
    dataset_text_field="text",
)
trainer.train()
trainer.model.push_to_hub("{hub_repo}")
tokenizer.push_to_hub("{hub_repo}")
"""
        job = api.create_job(
            docker_image="huggingface/trl-latest",
            command=["python", "-c", train_script],
            environment={"HF_TOKEN": api.token},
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
            import huggingface_hub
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
