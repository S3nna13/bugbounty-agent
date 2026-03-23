# ADR 0001 — Solo MVP stack

## Status

Accepted

## Context

Single developer, local-first workflow.

## Decision

- SQLite + on-disk blobs for evidence.
- CLI (`bb-agent`) before any HTTP API.
- LangGraph for explicit DAG and future checkpoints.

## Consequences

- Postgres/Redis deferred until multi-user or remote workers are required.
