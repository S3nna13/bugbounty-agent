#!/usr/bin/env python3
"""Standalone QLoRA fine-tuning script for HuggingFace Jobs.

Intended to be launched via subprocess from FineTuner, or directly via CLI.
All configuration is passed through CLI arguments (preferred) or environment
variables (legacy fallback for HF Jobs).
"""
from __future__ import annotations

import argparse
import os


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="QLoRA fine-tuning for vulnerability classifier")
    parser.add_argument("--base-model", default=os.environ.get("BB_BASE_MODEL", ""),
                        help="HuggingFace model ID (e.g. Qwen/Qwen2.5-Coder-7B-Instruct)")
    parser.add_argument("--dataset-repo", default=os.environ.get("BB_DATASET_REPO", ""),
                        help="HuggingFace dataset repo ID")
    parser.add_argument("--hub-repo", default=os.environ.get("BB_HUB_REPO", ""),
                        help="HuggingFace repo to push trained model to")
    parser.add_argument("--epochs", type=int, default=3, help="Number of training epochs")
    parser.add_argument("--batch-size", type=int, default=4, help="Per-device train batch size")
    parser.add_argument("--lora-r", type=int, default=16, help="LoRA rank")
    parser.add_argument("--lora-alpha", type=int, default=32, help="LoRA alpha")
    parser.add_argument("--output-dir", default="./output", help="Local output directory")
    parser.add_argument("--local-dataset", default=None,
                        help="Path to local JSONL training file (bypasses HF dataset repo)")
    args = parser.parse_args(argv)

    if not args.base_model or not args.dataset_repo or not args.hub_repo:
        parser.error("--base-model, --dataset-repo, and --hub-repo are all required")

    # Late imports so the module can be imported without heavy deps installed
    from datasets import load_dataset  # type: ignore[import]
    from peft import LoraConfig  # type: ignore[import]
    from transformers import AutoModelForCausalLM, AutoTokenizer  # type: ignore[import]
    from trl import SFTConfig, SFTTrainer  # type: ignore[import]

    model = AutoModelForCausalLM.from_pretrained(args.base_model, load_in_4bit=True)
    tokenizer = AutoTokenizer.from_pretrained(args.base_model)
    if args.local_dataset:
        dataset = load_dataset("json", data_files=args.local_dataset, split="train")
    else:
        dataset = load_dataset(args.dataset_repo, split="train")

    trainer = SFTTrainer(
        model=model,
        tokenizer=tokenizer,
        train_dataset=dataset,
        args=SFTConfig(
            output_dir=args.output_dir,
            num_train_epochs=args.epochs,
            per_device_train_batch_size=args.batch_size,
            fp16=True,
            save_strategy="steps",
            save_steps=100,
            resume_from_checkpoint=True,
        ),
        peft_config=LoraConfig(
            r=args.lora_r,
            lora_alpha=args.lora_alpha,
            target_modules="all-linear",
        ),
        dataset_text_field="text",
    )
    trainer.train()
    trainer.model.push_to_hub(args.hub_repo)
    tokenizer.push_to_hub(args.hub_repo)


if __name__ == "__main__":
    main()
