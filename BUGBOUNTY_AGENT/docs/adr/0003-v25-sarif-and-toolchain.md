# ADR 0003 — v2.5 SARIF-first toolchain

## Status

Accepted

## Context

Multiple scanners (Semgrep, Trivy, Gitleaks) emit SARIF or SARIF-compatible output. Normalizing into one internal shape reduces duplicate logic and supports DefectDojo-style export.

## Decision

1. Ingest **SARIF 2.1** into `FindingRecord`, storing interchange metadata under `raw.unified`.
2. Prefer **SARIF** from Trivy instead of JSON for a single interchange path.
3. Add **Gitleaks** and **ZAP** (passive) behind `allow_tools` and existing policy guards.

## Consequences

- Consumers of raw Trivy JSON must migrate to SARIF or use `raw` from findings.
- ZAP requires operational setup (daemon + env vars); CI may skip dynamic tests.
