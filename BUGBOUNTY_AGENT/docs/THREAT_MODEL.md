# Lightweight threat model (STRIDE sketch)

| Component        | Threats | Mitigations |
|-----------------|---------|-------------|
| Orchestrator CLI | Tampering, Elevation | Local OS permissions; no remote admin in MVP |
| Tool subprocess  | Malicious argv injection | Allowlisted tools; PolicyEngine; timeouts |
| LLM (future)     | Prompt injection via tool stdout | `safety/assess_tool_output`; max size |
| Evidence store   | Disclosure | Local disk ACLs; no cloud sync by default |
| Audit log        | Repudiation | Append-only JSONL with record hash |

Review before exposing any HTTP API or multi-user access.
