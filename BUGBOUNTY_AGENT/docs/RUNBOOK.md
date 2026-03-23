# Runbook (solo MVP)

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
