# Model roadmap

## MVP

- Use **hosted LLM APIs** (OpenAI-compatible) only if/when triage nodes are added.
- No custom QLoRA until the CLI pipeline and evidence model are stable.

## Eval

- Track **CyberSecEval**-style refusal/insecure-code prompts for any code-generating step.
- Optional: compare **Qwen2.5-Coder** vs **Llama 3.1** for triage latency on Semgrep SARIF snippets.

## Fine-tuning (later)

- QLoRA on CWE-labeled snippets (BigVul / DiverseVul mirrors on Hugging Face) only with a held-out suite.
