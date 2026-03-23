# BUGBOUNTY_AGENT package

Submodules:

- `policy/` — `ScopeManifest`, `PolicyEngine`, append-only `AuditLog`
- `evidence/` — SQLite + blob directory
- `tools/` — subprocess runners and adapters (subfinder, httpx, nuclei, semgrep, trivy)
- `orchestrator/` — LangGraph DAG
- `reporting/` — Jinja2 Markdown + draft CVSS vectors
- `rag/` — keyword retrieval over CWE snippets
- `critic/` — lightweight finding checks
- `safety/` — tool-output heuristics before LLM
- `eval/` — lab smoke harness
- `docs/` — charter, threat model, ADRs, runbook, model roadmap
- `configs/` — example scope YAML
- `schemas/` — JSON schemas for engagement / finding
- `sandbox/` — optional Docker image for CLI tools

Project overview and install: see **README.md** at the repository root.
