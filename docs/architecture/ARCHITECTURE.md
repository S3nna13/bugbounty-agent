# Architecture: bugbounty-agent
_Last updated: 2026-04-02 | Phase: v5.2 Production_
_Architect reviews: 1_

---

## System Overview
> bugbounty-agent is an AI-powered bug bounty automation tool that orchestrates security tool execution (recon, SAST, DAST, vulnerability scanning), enriches findings with ML triage and threat intelligence, and manages the full lifecycle of vulnerability reports across four bug bounty platforms. It operates under a deny-by-default policy engine with scope enforcement, audit logging, kill switch, and tool gating. Two execution modes exist: a LangGraph DAG orchestrator for structured engagements, and an autonomous EngagementBrain agent pool for iterative goal-driven scanning.

---

## Tech Stack
| Layer | Technology | Rationale |
|-------|-----------|----------|
| Language | Python 3.11+ | Ecosystem fit for security tooling, ML, and LLM integration |
| Orchestration | LangGraph (StateGraph) | DAG-based workflow with parallel fan-out/fan-in support |
| LLM (primary) | Anthropic Claude (claude-opus-4-6) | Agentic tool-use loop for chat interface and report narrative |
| LLM (local) | Ollama (llama3) | Cost-free local inference with fallback to Claude |
| Policy | Pydantic v2 (ScopeManifest) | Typed, validated scope definitions with deny-by-default |
| Evidence Store | SQLite (WAL mode) + content-addressed blobs | Lightweight, embedded, no external DB dependency |
| ML Triage | sentence-transformers (all-MiniLM-L6-v2) + SecureModernBERT-NER | Entity extraction and vulnerability scoring |
| RAG | ChromaDB + all-MiniLM-L6-v2 | CWE snippet retrieval for finding enrichment |
| Deduplication | SHA-256 hash + cosine similarity (union-find clustering) | Two-pass exact + semantic dedup |
| Threat Intel | NVD API + EPSS + CISA KEV | CVE enrichment with exploitation probability |
| Platforms | HackerOne, Bugcrowd, Intigriti, YesWeHack (httpx) | Bidirectional report submission and status sync |
| Training | QLoRA via TRL + PEFT on HuggingFace | Fine-tuning triage model on collected samples |
| CLI | Click | Subcommand-based CLI (run, chat, sync, submit, watch, finetune, eval) |
| Observability | Prometheus + OpenTelemetry (optional) | Metrics, tracing; graceful no-op when not installed |
| Config | pydantic-settings + .env | Centralized secrets management with SecretStr |
| Reporting | Jinja2 + WeasyPrint (PDF) | Markdown/PDF/SARIF report generation |
| Notifications | Slack/Discord webhooks (requests) | Critical finding and engagement-complete alerts |
| Containerization | Docker + docker-compose | Sandboxed tool execution with ContainerExecutor |

---

## Component Map
| Component | Responsibility | Depends On | Status |
|-----------|---------------|------------|--------|
| orchestrator/graph.py | LangGraph DAG builder (sequential + parallel) | nodes/*, policy, evidence, tools/adapters | Active |
| orchestrator/nodes/ | Node implementations (validate, recon, sast, scan, dynamic, report) | tools/adapters, policy/guards, parsers | Active |
| orchestrator/parsers.py | Tool output parsing (nuclei JSONL, dnsx, ZAP) | evidence/models | Active |
| agents/brain.py | Autonomous engagement controller (goal-driven loop) | agents/pool, policy, evidence | Active |
| agents/pool.py | Thread-pool agent dispatcher (AgentTask/AgentResult) | (none -- leaf) | Active |
| agents/{recon,exploit,report}.py | Domain-specific agent implementations | tools/adapters, policy, evidence | Active |
| policy/engine.py | Deny-by-default tool and target authorization | policy/schema | Active |
| policy/guards.py | Composite guard (tool + target scope check) | policy/engine, policy/audit | Active |
| policy/schema.py | ScopeManifest Pydantic model + host/URL scope matching | (none -- leaf) | Active |
| policy/audit.py | Append-only JSONL audit log | (none -- leaf) | Active |
| tools/runner.py | Subprocess executor with timeout, allowlist, env filtering | sandbox/executor (ALLOWED_ENV_KEYS) | Active |
| tools/registry.py | Tool capability metadata registry | (none -- leaf) | Active |
| tools/adapters/*.py | 15+ security tool subprocess wrappers | tools/runner | Active |
| evidence/store.py | SQLite evidence store with content-addressed blobs | evidence/models | Active |
| evidence/models.py | Pydantic domain models (Engagement, Finding, Evidence, ToolRun) | (none -- leaf) | Active |
| chat/agent.py | Claude agentic tool-use loop | chat/dispatch, chat/context, chat/session | Active |
| chat/dispatch.py | Tool routing with policy gating and safety assessment | policy, safety/redteam, evidence | Active |
| chat/repl.py | Interactive REPL (rich + prompt_toolkit) | chat/agent | Active |
| ml/triage.py | NER entity extraction + vulnerability scoring | evidence/models | Active |
| ml/dedup.py | Exact + semantic finding deduplication | evidence/models | Active |
| rag/retrieve.py | ChromaDB vector search with keyword fallback | (none -- leaf) | Active |
| intel/engine.py | CVE intelligence orchestrator (NVD + EPSS + KEV) | intel/{nvd,epss,kev} | Active |
| platforms/adapter.py | Platform protocol definition | (none -- leaf) | Active |
| platforms/{hackerone,bugcrowd,intigriti,yeswehack}.py | Platform API adapters | platforms/adapter | Active |
| platforms/bridge.py | Platform submission bridge with dedup + async support | platforms/adapter, evidence | Active |
| training/finetune.py | QLoRA fine-tuning launcher (HuggingFace Jobs) | training/train | Active |
| training/collector.py | Training sample collection from findings | evidence | Active |
| critic/verifier.py | Multi-check finding verification (heuristic + LLM) | model_router | Active |
| model_router/router.py | Ollama-first with Claude fallback | model_router/ollama | Active |
| safety/redteam.py | Heuristic output safety assessment (prompt injection, credential leaks) | (none -- leaf) | Active |
| notifications/webhook.py | Slack/Discord webhook notifier | (none -- leaf) | Active |
| observability.py | Prometheus metrics + OTEL tracing (no-op fallback) | (none -- leaf) | Active |
| sandbox/executor.py | Docker container-based tool execution with host fallback | (none -- leaf) | Active |
| config.py | Centralized settings with pydantic-settings + fallback | (none -- leaf) | Active |

---

## Sequence / Flow Diagrams

### Orchestrator DAG (Sequential)
```
START -> validate -> recon -> sast -> scan -> dynamic -> report -> END
```

### Orchestrator DAG (Parallel)
```
START -> validate -> [recon || sast] -> merge -> scan -> dynamic -> report -> END
```

### Chat Agentic Loop
```
User -> ChatAgent.chat() -> Anthropic API (tool_use loop)
  -> ToolDispatcher.dispatch() -> guard_tool() -> tool impl
  -> assess_tool_output() -> _summarize_tool_output() -> back to LLM
  -> repeat until end_turn -> persist message -> return text
```

### Autonomous Brain Loop
```
EngagementBrain.run()
  -> _build_plan() -> AgentPool.dispatch_parallel(tasks)
  -> check _is_goal_achieved() or _has_unrecoverable_error()
  -> repeat up to max_agent_iterations or time_budget_sec
```

---

## Non-functional Requirements
| Requirement | Target | Status |
|-------------|--------|--------|
| Scope enforcement | Deny-by-default; every tool gated via PolicyEngine | Open |
| Audit trail | Every tool invocation, policy decision, LLM call logged | Open |
| Concurrent engagements | Not yet supported (single SQLite, module-level globals) | Open |
| Graceful degradation | ML, RAG, threat-intel, observability all optional with fallbacks | Open |
| Timeout enforcement | Per-tool (600s default), per-engagement (3600s default) | Open |
| Kill switch | File-based kill switch halts all tool invocations | Open |

---

## Deployment Topology
```
Host / Docker
  bb-agent CLI (Python 3.11+)
    |-- SQLite (bb_agent.sqlite3) + blobs/
    |-- External tools: subfinder, httpx, nuclei, etc. (on PATH or in Docker)
    |-- Optional: ZAP proxy (localhost:8080)
    |-- Optional: Ollama (localhost:11434)
    |-- Optional: Prometheus (localhost:9090) + Grafana
    |-- External APIs: Anthropic, NVD, EPSS, HackerOne, Bugcrowd, etc.
```

---

## Active Decisions

### ADR-001: SQLite as Evidence Store
- **Date:** 2026-04-02 (inferred from codebase)
- **Context:** Need persistent storage for engagements, findings, evidence, tool runs, and platform reports
- **Decision:** SQLite with WAL mode + content-addressed blob directory
- **Alternatives:** PostgreSQL (overkill for single-user CLI), plain JSON files (no querying)
- **Consequences:** Single-writer limitation; no concurrent engagement support without connection pooling; `check_same_thread=False` enables cross-thread access but no real concurrency protection beyond threading.Lock on findings list

### ADR-002: LangGraph for Orchestration
- **Date:** 2026-04-02 (inferred)
- **Context:** Need a DAG runner for multi-step security engagement workflows
- **Decision:** LangGraph StateGraph with TypedDict state and operator.add for parallel branch merging
- **Alternatives:** Prefect/Airflow (too heavy), plain function chaining (no parallelism), Celery (overkill)
- **Consequences:** Good fan-out/fan-in support; however, tool adapter imports are pulled into graph.py for test mock compatibility (architectural smell)

### ADR-003: Deny-by-Default Policy Engine
- **Date:** 2026-04-02 (inferred)
- **Context:** Bug bounty tool must never act outside authorized scope
- **Decision:** PolicyEngine checks tool allowlist + target scope on every invocation; file-based kill switch
- **Alternatives:** Role-based access (unnecessary for single-operator), no policy (unsafe)
- **Consequences:** Every tool call pays the cost of scope checking; kill switch is file-based (TOCTOU mitigated by reading content, not stat)

### ADR-004: Dual Execution Modes
- **Date:** 2026-04-02 (inferred)
- **Context:** Users need both structured (DAG) and autonomous (agent) engagement modes
- **Decision:** Orchestrator (graph.py) for structured runs; EngagementBrain (brain.py) for autonomous
- **Alternatives:** Single unified mode
- **Consequences:** Two separate code paths for the same tools; brain.py duplicates some orchestrator logic; agents create their own PolicyEngine instances

---

## Open Questions
- [ ] Should EvidenceStore use connection pooling for concurrent engagement support? (owner: architect, target: v6)
- [ ] Is the dual orchestrator/brain architecture sustainable, or should they converge? (owner: architect, target: v6)
- [ ] Should ContainerExecutor be the default path instead of host execution? (owner: architect, target: v6)
- [ ] Is all-MiniLM-L6-v2 (384-dim) sufficient for security domain text? (owner: ML team, target: v6)
- [ ] Should the tool adapter import pattern in graph.py be refactored? (owner: architect, target: v5.3)

---

## Risk Flags

- **[CRITICAL]** **EvidenceStore creates a new SQLite connection per operation (`_conn()`) with no pooling or transaction management.** At 100 concurrent engagements, this will cause SQLite lock contention, `database is locked` errors, and potential data corruption. The `check_same_thread=False` flag bypasses Python's thread-safety check but does not solve SQLite's single-writer constraint. Mitigation: implement connection pooling (e.g., a thread-local connection or a pool with WAL mode), or migrate to PostgreSQL for multi-engagement scenarios.

- **[CRITICAL]** **Module-level mutable state prevents concurrent engagements.** `_findings_lock` (threading.Lock in state.py), `_OOS_PATTERN_CACHE` (dict in schema.py), `_PIPELINE_CACHE` (dict in triage.py), `_MODEL_CACHE` (dict in dedup.py and retrieve.py), `_CHROMA_CLIENT`/`_CHROMA_COLLECTION` (in retrieve.py), Ollama availability cache (in router.py), and `_settings` singleton (in config.py) are all module-level globals. These are not engagement-scoped and would cause cross-contamination between concurrent engagements.

- **[HIGH]** **The recon node (recon.py) is a 200-line monolithic function** with deeply nested conditionals (7+ levels of nesting). Every tool in the recon phase is sequentially chained inside a single `for domain` loop with repeated guard_tool/add_tool_run/error-handling boilerplate. This is fragile, hard to test, and will not scale as new recon tools are added.

- **[HIGH]** **Tool adapter imports in graph.py exist solely for test mock.patch compatibility** (lines 35-49, all marked `# noqa: F401`). Node modules then resolve these via `sys.modules["BUGBOUNTY_AGENT.orchestrator.graph"]` at call time. This is an inverted dependency that makes graph.py a God Module importing every adapter. The correct fix is dependency injection via RunContext or a tool registry.

- **[HIGH]** **PlatformBridge.async_submit_finding wraps synchronous code in run_in_executor**, and the class-level `_sem = asyncio.Semaphore(5)` is created at import time (not bound to any event loop). This will fail if the semaphore is accessed from a different event loop than the one active at import time. The async methods are also never called from the sync-only codebase, making them dead code with a latent bug.

- **[HIGH]** **No retry/backoff on external tool subprocess execution.** `run_tool()` in runner.py executes once and returns. If nuclei or subfinder fails due to transient network issues, the entire engagement step fails silently (logged as `skip`). The `tenacity` library is a declared dependency but never used.

- **[HIGH]** **ChatAgent._sync_dispatcher() pushes mutable state by direct attribute mutation** across agent and dispatcher, including private attributes (`_policy`, `_scope_path`, `_active_scan_approved`). This creates temporal coupling where forgetting to call `_sync_dispatcher()` before any operation produces stale state bugs.

- **[HIGH]** **The `host_in_scope` function checks out-of-scope patterns AFTER the in-scope check returns False** (line 200 in schema.py). This means the OOS patterns are only evaluated for hosts already determined to be in scope, which is logically correct but confusingly ordered. More critically, the function returns `False` at line 204 even for hosts that match an OOS pattern AND an in-scope domain -- the OOS check at line 200 only runs for hosts that already passed the in-scope check, so a host matching both `domains` and `out_of_scope_patterns` will be ALLOWED (line 189 returns True before OOS check).

- **[LOW]** **`datetime.datetime.utcnow()` usage in store.py** (lines 299, 330, 347) is deprecated in Python 3.12+. The models.py file correctly uses `datetime.now(UTC)` but the store methods import datetime locally and use the deprecated form.

- **[LOW]** **Webhook notifier mixes `requests` and `httpx` libraries.** Platform adapters use `httpx`, notifications use `requests`. Both are declared dependencies. This is not a bug but increases the dependency surface unnecessarily.

- **[LOW]** **The `v4` and `v5` optional dependency groups in pyproject.toml reference `bugbounty-agent[...]` self-referentially**, which works with pip but may confuse some build tools and makes the dependency graph circular in metadata.
