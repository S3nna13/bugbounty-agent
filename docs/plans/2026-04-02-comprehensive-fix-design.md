# Comprehensive Fix Design — bugbounty-agent v5.1

**Date:** 2026-04-02
**Status:** Approved
**Scope:** All 130+ findings from full 8-subsystem codebase review

## Architecture

8 independent agents run in parallel, each owning a non-overlapping file set.
Each agent implements all findings for its subsystem, then one integration pass
verifies nothing conflicts and runs pytest.

## Workstream Boundaries

| Agent | Subsystem | Files Owned |
|-------|-----------|-------------|
| A | Policy & Safety | `policy/`, `safety/` |
| B | Tools & Sandbox | `tools/`, `sandbox/` |
| C | Orchestrator & Agents | `orchestrator/`, `agents/` |
| D | Platforms & Reporting | `platforms/`, `reporting/`, `ingest/`, `export/` |
| E | ML / RAG / Routing | `ml/`, `rag/`, `model_router/`, `critic/` |
| F | Intel Engine | `intel/` |
| G | Chat / CLI / Config | `chat/`, `cli.py`, `config.py`, `evidence/` |
| H | Training & DevOps | `training/`, `Dockerfile`, `docker-compose.yml`, `.github/`, `schemas/` |

## New Modules

- `sandbox/executor.py` — ContainerExecutor wrapping `docker run --rm --network=none --cap-drop ALL`
- `intel/cache.py` — TTL-aware disk cache for KEV/EPSS
- `policy/chain.py` — hash-chain audit log verifier

## Key Decisions

- SecretStr changes isolated to `config.py` (Agent G)
- `runner.py` env filtering uses `ALLOWED_ENV_KEYS` constant (Agent B)
- JSON schemas get enum constraints matching existing Pydantic models (Agent H)
- `trust_remote_code` removed; datasets loaded via manual HTTP
- Each agent commits with conventional commit: `fix(<subsystem>): ...`

## Critical Fixes Per Agent

### A — Policy & Safety
- Fix CIDR matching: `ip_address in ip_network(cidr)` not `== network_address`
- Apply `out_of_scope_patterns` in `host_in_scope()`
- Fix IPv6 handling
- Add target scope validation to `@guard_tool`
- Implement audit log hash chain with `prev_hash`
- Add file locking to `audit.jsonl` append
- Fix SHA-256 truncation (full 256 bits)
- Fix TOCTOU on kill-switch with atomic read
- Add ReDoS protection: compile user regex with timeout
- Fix redteam first-match-wins ordering
- Promote `oob_callback_hit` and `jwt_in_output` to `"block"` action
- Fix nuclei passive-safe exclusions in active mode

### B — Tools & Sandbox
- Implement `ContainerExecutor` in `sandbox/executor.py`
- Fix `runner.py` timeout: call `proc.kill(); proc.wait()`
- Filter `os.environ` to `ALLOWED_ENV_KEYS` allowlist
- Add binary argv allowlist validation in `run_tool`
- Sanitize `domain` as RFC 1123 hostname before subfinder
- Validate `record_types` against DNS type allowlist
- Fix ZAP SSRF: validate and URL-encode `target_url`
- Validate IPs are globally routable in threat intel adapters
- Register all 10 missing tools in registry
- Add `destructive` capability tags

### C — Orchestrator & Agents
- Protect `ctx.findings` with `asyncio.Lock`
- Implement `node_validate` (schema validation, scope re-check)
- Fix `run_graph` timeout to kill child processes
- Fix `urls.txt` overwrite — append per domain
- Fix brain loop `break` — implement real iteration with exit conditions
- Implement `_build_plan` that generates task-specific plans
- Route exploit agent nuclei calls through `NucleiParams`

### D — Platforms & Reporting
- Fix HackerOne API payload (correct relationships structure)
- Fix duplicate detection (content hash, not title-only)
- Fix silent `list_reports` failure — raise on error
- Add rate limiting with `asyncio.Semaphore` + backoff
- Enable Jinja2 `autoescape=True`
- Fix CVSS vectors to match their declared scores
- Add SARIF version check in ingest
- Implement `sarif_bundle.py` exporter

### E — ML / RAG / Routing
- Cache `SentenceTransformer` at module level (singleton)
- Fix dedup O(n²) → batched matrix cosine similarity
- Fix greedy clustering false-negative
- Add cosine similarity threshold (≥ 0.6) to RAG retrieval
- Wire actual ML model in `score_snippet_local`
- Fix three-tier score collapse to continuous scoring
- Cache Ollama availability check (TTL 30s)
- Add retry with backoff to model router
- Implement real verifier (second-pass LLM + CVSS cross-check)

### F — Intel Engine
- Cache KEV catalog as module-level singleton with 1h TTL
- Batch EPSS API calls (comma-separated CVE IDs)
- Replace bare `except: pass` with logged warnings
- Add `requests is None` guard with clear error message
- Fix CVE regex with word boundary anchors
- Add `__init__` cache for `CVEIntelEngine` bulk operations

### G — Chat / CLI / Config
- Fix `scope_path = str(model_fields_set)` → store real path
- Constrain `load_scope` to scopes directory (path traversal fix)
- Implement sliding-window message history (last 20 turns)
- Store tool result summaries not raw output in history
- Use `pydantic.SecretStr` for all credential fields
- Add startup API key validation
- Fix SQLite WAL mode + `check_same_thread=False` in session and evidence stores
- Fix `assess_tool_output` — also act on `"audit"` action
- Fix REPL `/resume` to actually load session context
- Set `0o600` permissions on FileHistory file
- Fix `approve_active_scan` to require human REPL command

### H — Training & DevOps
- Remove `trust_remote_code=True` from eval
- Move inline `python -c` training script to `training/train.py`
- Add data validation in `collector.export_jsonl`
- Pin all Go tool versions in Dockerfile
- Bind ZAP/Prometheus/Grafana to `127.0.0.1` in docker-compose
- Add Redis password
- Add linting (ruff), type-check (mypy), dep audit (pip-audit) to CI
- Add enum + format constraints to JSON schemas

## Testing

Each agent runs `python -m py_compile` on every modified file.
Full `pytest tests/` after all agents complete.

## Commit Convention

`fix(policy): implement CIDR range membership and scope guard target validation`
`fix(tools): add ContainerExecutor sandbox and restrict subprocess environment`
etc.
