# BugBounty-Agent v4.0.0: Intelligence Loop Design

**Date:** 2026-04-01
**Status:** Approved
**Scope:** Platform Integration (A), Autonomous Multi-Agent System (B), Fine-tuning + Eval Pipeline (C)

---

## Overview

v4.0.0 unifies three capabilities into a single compounding intelligence loop:

1. **Platform Integration** — bidirectional sync with HackerOne, Bugcrowd, Intigriti, YesWeHack
2. **Autonomous Multi-Agent System** — planner + specialized recon/exploit/report agents
3. **Fine-tuning + Eval Pipeline** — platform feedback → QLoRA → local Ollama serving

Every engagement makes the agent smarter and cheaper to run. Platform feedback labels training data. Fine-tuned local models replace Claude API calls for triage/scoring. The planner reads live scope from platforms so engagements are always in-bounds.

---

## Architecture

```
bb-agent chat / bb-agent run / bb-agent run-auto
        ↓
  EngagementBrain
   ├─ PlatformBridge        ← sync scope IN, push reports OUT
   │   ├─ HackerOneAdapter
   │   ├─ BugcrowdAdapter
   │   ├─ IntigritiAdapter
   │   └─ YesWeHackAdapter
   │
   ├─ AgentPool             ← autonomous sub-agents
   │   ├─ ReconAgent        (subfinder, dnsx, katana)
   │   ├─ ExploitAgent      (nuclei, ZAP, naabu, PoC generation)
   │   └─ ReportAgent       (draft, dedup, submit to platform)
   │
   ├─ ModelRouter           ← Ollama-first → Claude API fallback
   │
   └─ TrainingDataCollector ← platform feedback → labeled JSONL → QLoRA
```

**Preserved unchanged:** `PolicyEngine`, `AuditLog`, `EvidenceStore`, `ScopeManifest`,
`guard_tool()`, `assess_tool_output()`. Every agent call, platform API call, and model
inference passes through the same policy/audit stack. Fully autonomous ≠ policy-bypassing.

---

## Section 1: Platform Integration

### PlatformAdapter Protocol

```python
class PlatformAdapter(Protocol):
    def sync_scope(self, program_handle: str) -> ScopeManifest
    def list_reports(self, program_handle: str) -> list[PlatformReport]
    def submit_report(self, finding: FindingRecord, program_handle: str) -> str
    def get_report_status(self, report_id: str) -> ReportStatus
    def add_comment(self, report_id: str, comment: str) -> None
```

### Bidirectional Sync Flow

1. `bb-agent sync` — pulls live scope → writes `scope.yaml` + updates `ScopeManifest` in DB
2. After each engagement → `ReportAgent` deduplicates against `list_reports()` → submits only novel findings
3. `bb-agent watch` polls `get_report_status()` every N minutes → status changes update `FindingRecord.status` and feed `TrainingDataCollector`

### Deduplication

Two-pass:
- Exact URL + title SHA256 hash
- Sentence-transformer cosine similarity > 0.85 against existing platform report titles

Duplicate submissions are audited and skipped, never silently dropped.

### Authentication

Per-platform API tokens in `.env` / `Settings`:
- `HACKERONE_API_TOKEN`
- `BUGCROWD_API_KEY`
- `INTIGRITI_CLIENT_SECRET`
- `YESWEHACK_TOKEN`

Never written to disk or logged.

### New CLI Commands

```
bb-agent sync    --platform <h1|bugcrowd|intigriti|yeswehack> --program <handle>
bb-agent submit  --engagement-id <id> --platform <...> --program <handle> [--dry-run]
bb-agent watch   --platform <...> --program <handle> [--interval 300]
```

---

## Section 2: Autonomous Multi-Agent System

### Planner Loop

```python
EngagementBrain.run_autonomous(scope, engagement_id):
    1. PlatformBridge.sync_scope()             # fresh in-bounds targets
    2. plan = ModelRouter.plan_attack(scope, findings_so_far)
       # returns ordered list of AgentTask objects
    3. for task in plan:
           policy.allow_tool(task.tool) + allow_target_host(task.target)  # hard gate
           if allowed: AgentPool.dispatch(task)
    4. findings = EvidenceStore.list_findings(engagement_id)
    5. if new_high_sev_findings: ReportAgent.submit()
    6. if plan.exhausted or time_budget_exceeded: stop
```

### Specialized Agents

| Agent | Responsibility | Tools |
|---|---|---|
| `ReconAgent` | Enumerate attack surface | subfinder, dnsx, httpx, katana |
| `ExploitAgent` | Generate + execute PoCs | nuclei, naabu, ZAP, generated templates |
| `ReportAgent` | Draft narrative, dedup, submit | ModelRouter + PlatformBridge |

### ExploitAgent PoC Generation

1. `ModelRouter` generates nuclei template or curl PoC for candidate finding
2. Template syntax validated before execution
3. `guard_tool()` + `assess_tool_output()` gate execution — no exceptions
4. Generated templates saved to `data_dir/generated_templates/` and audited

### Safety Constraints

- `PolicyEngine` scope check before every network action
- `AuditLog` records every agent dispatch, generated template, platform submission
- `time_budget_sec` and `max_agent_iterations` caps prevent runaway loops
- `assess_tool_output()` gates all tool stdout before LLM sees it

### New ScopeManifest Fields

```yaml
autonomous_mode: true
time_budget_sec: 3600
max_agent_iterations: 50
allow_poc_generation: true
platform: hackerone
program_handle: acme-corp
```

### New CLI Command

```
bb-agent run-auto --scope scope.yaml
```

---

## Section 3: Fine-tuning + Eval Pipeline

### Training Data Collection

Platform feedback is the labeling signal — no human annotation required:

```
FindingRecord + ReportStatus (accepted/duplicate/N/A/informative)
    → {"text": finding.description, "label": "accepted", "severity": "high"}
```

Stored in `EvidenceStore.training_samples`. Auto-triggers fine-tuning at N samples
(configurable via `TRAINING_SAMPLE_THRESHOLD`, default 500).

### Fine-tuning (HuggingFace Jobs)

```
bb-agent finetune --base-model Qwen2.5-Coder-7B --samples 500 --push-to hub/user/bb-triage
```

1. Pull labeled samples from `EvidenceStore`
2. Upload dataset to HuggingFace Hub (private repo)
3. Launch QLoRA job via `huggingface_hub.HfApi` + TRL `SFTTrainer`
4. Merge adapter, push GGUF `Q4_K_M` quantized model to Hub
5. Structlog notification when complete

### Local Serving (ModelRouter → Ollama)

```
bb-agent model pull --from hub/user/bb-triage   # download GGUF → ollama
bb-agent model set-default local                 # future scans use local model
```

`ModelRouter` priority:
1. Local Ollama (`ollama.chat()`)
2. Claude API fallback (if Ollama unreachable or confidence < threshold)

Latency and fallback events structlog'd.

### Eval Harness

```
bb-agent eval --suite cyberseqeval --model local
bb-agent eval --suite internal --model local --compare claude-opus-4-6
```

- **CyberSecEval suite:** refusal prompts → false-positive rate on out-of-scope requests
- **Internal suite:** BigVul/DiverseVul held-out set → precision/recall on vuln classification
- **Side-by-side:** local model vs Claude API (accuracy, latency, cost per finding)

### New CLI Commands

```
bb-agent finetune  --base-model <model> [--samples N] [--push-to <hub-repo>]
bb-agent model     pull|set-default|status
bb-agent eval      --suite <cyberseqeval|internal> [--model <local|claude>] [--compare <model>]
```

---

## New Modules

```
BUGBOUNTY_AGENT/
  platforms/
    __init__.py        # PlatformAdapter protocol + PlatformBridge export
    adapter.py         # PlatformAdapter Protocol, PlatformReport, ReportStatus models
    bridge.py          # PlatformBridge: sync_scope, submit, watch, dedup
    hackerone.py       # HackerOneAdapter (REST API v1)
    bugcrowd.py        # BugcrowdAdapter (REST API v3)
    intigriti.py       # IntigritiAdapter (REST API v2)
    yeswehack.py       # YesWeHackAdapter (REST API)
  agents/
    __init__.py        # AgentPool export
    brain.py           # EngagementBrain: planner loop, task dispatch
    pool.py            # AgentPool: dispatch, concurrency, result collection
    recon.py           # ReconAgent wrapper
    exploit.py         # ExploitAgent: PoC generation + execution
    report.py          # ReportAgent: narrative + platform submission
  model_router/
    __init__.py
    router.py          # ModelRouter: Ollama-first → Claude fallback
    ollama.py          # Ollama client wrapper
  training/
    __init__.py
    collector.py       # TrainingDataCollector: EvidenceStore → labeled JSONL
    finetune.py        # HuggingFace Jobs QLoRA launcher
    eval.py            # Eval harness: CyberSecEval + internal suite
```

---

## EvidenceStore Additions

```sql
CREATE TABLE IF NOT EXISTS training_samples (
    id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    finding_id TEXT NOT NULL,
    text TEXT NOT NULL,
    label TEXT NOT NULL,       -- accepted/duplicate/na/informative
    severity TEXT NOT NULL,
    platform TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS platform_reports (
    id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    finding_id TEXT NOT NULL,
    platform TEXT NOT NULL,
    program_handle TEXT NOT NULL,
    platform_report_id TEXT NOT NULL,
    status TEXT NOT NULL,
    submitted_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS agent_tasks (
    id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    agent TEXT NOT NULL,
    tool TEXT NOT NULL,
    target TEXT NOT NULL,
    status TEXT NOT NULL,      -- pending/running/done/failed/blocked
    result TEXT,
    created_at TEXT NOT NULL,
    completed_at TEXT
);
```

---

## New Dependencies

```toml
[project.optional-dependencies]
platforms = [
    "httpx>=0.27.0",
    "tenacity>=8.3.0",          # already in core
]
agents = [
    "anthropic>=0.28.0",        # already in chat
]
training = [
    "huggingface_hub>=0.23.0",
    "trl>=0.9.0",
    "peft>=0.11.0",
    "datasets>=2.19.0",
    "ollama>=0.2.0",
]
eval = [
    "datasets>=2.19.0",
]
v4 = [
    "bugbounty-agent[platforms,agents,training,eval]",
]
```

---

## Test Coverage

```
tests/unit/
  test_platform_adapter.py       # protocol compliance, mock HTTP responses
  test_platform_bridge.py        # dedup logic, scope sync, dry-run submit
  test_hackerone_adapter.py      # API shape, auth, pagination, error handling
  test_bugcrowd_adapter.py
  test_intigriti_adapter.py
  test_yeswehack_adapter.py
  test_engagement_brain.py       # planner loop, policy gate, iteration cap
  test_exploit_agent.py          # PoC generation gated by guard_tool + assess_tool_output
  test_model_router.py           # Ollama-first fallback, confidence threshold
  test_training_collector.py     # platform feedback → labeled JSONL, threshold trigger
  test_finetune.py               # HF Jobs launch, GGUF push (mocked HfApi)
  test_eval_harness.py           # CyberSecEval refusal suite, internal BigVul suite
```

---

## Delivery Milestones

| Milestone | Deliverable |
|-----------|-------------|
| M1 | `PlatformBridge` + HackerOne adapter; `bb-agent sync` + `bb-agent submit --dry-run` |
| M2 | Bugcrowd + Intigriti + YesWeHack adapters; `bb-agent watch` |
| M3 | `EngagementBrain` planner + `ReconAgent` + `ReportAgent`; `bb-agent run-auto` |
| M4 | `ExploitAgent` PoC generation; full autonomous loop end-to-end |
| M5 | `TrainingDataCollector` + `ModelRouter` + Ollama serving |
| M6 | QLoRA fine-tuning pipeline + eval harness; `bb-agent finetune` + `bb-agent eval` |
