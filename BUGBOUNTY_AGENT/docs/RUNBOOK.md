# Runbook (solo MVP)

## v2.5 additions

- **SARIF**: Semgrep, Trivy, and Gitleaks outputs are ingested as normalized findings (`raw.unified`).
- **Gitleaks**: runs in the SAST phase when `gitleaks` is in `allow_tools` and `--code-path` is set.
- **ZAP**: passive spider + alerts in the **dynamic** phase when `zap` is allowed; requires `ZAP_PROXY` (e.g. `http://127.0.0.1:8080`) and `ZAP_API_KEY`, and a running ZAP instance.
- **API engagements**: set `engagement_profile: api` and optional `openapi_url` / `openapi_path` (audit metadata).
- **Methodology mapping**: recon aligns with WSTG information gathering; SAST with code review chapters; Nuclei/ZAP with dynamic testing (stay within program scope).

## Kill switch

- Set `kill_switch_file` in scope YAML to a path; **creating** that file denies all tool calls.
- Remove the file to resume.

## Logs

- Structured audit: `<data-dir>/audit.jsonl`
- SQLite: `<data-dir>/bb_agent.sqlite3`

## LLM provider outage

- Orchestrator MVP does not require an LLM; if triage is added later, fail closed and surface error in steps.

## Disk full

- Evidence blobs live under `<data-dir>/blobs/`; prune old engagements manually in MVP.
