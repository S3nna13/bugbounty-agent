# Project charter (MVP)

## Vision

Assist a solo researcher in **authorized** assessments by combining deterministic scanners with structured evidence and draft reports.

## Goals

- Scoped runs with **deny-by-default** tool policy and **append-only** audit logs.
- SQLite + local blobs for reproducibility on one machine.
- LangGraph orchestration with a linear MVP DAG (recon → SAST → Nuclei → report).

## Non-goals

- Attacking out-of-scope systems.
- Fully autonomous exploitation of production without human review.
- SOC2/PCI product claims.

## Success metrics (tune locally)

- End-to-end CLI run completes on a lab target with a `report.md` referencing stored tool runs.
- Zero policy denials for in-scope targets when tools are installed.
