# NOCTUA

> *"Noctua is the on-call engineer that fixes what it can prove, undoes what it can't, and wakes you only when it should."*

Open-source autonomous on-call agent for Kubernetes incident response, built with deterministic policy guardrails, a tool-less quarantine reader, SLO verification with automatic rollback, a hash-chained audit trail, and a three-path kill switch.

## Repository Structure
- `agent/` — Python 3.12 `noctua` package (policy engine, audit log, kill switch, tools, state machine, FastAPI SSE server)
- `cluster/` — `kind` cluster configuration, `shop` demo manifests, Prometheus/Alertmanager rules, and chaos scripts
- `dashboard/` — React 18 + TypeScript + Vite + Tailwind live incident console
- `traces/` — Recorded replay fixtures and end-to-end incident traces
- `trap-pack-results/` — Adversarial Trap Pack harness outputs (`inputs/` for external suites)
- `docs/` — Architecture and operational documentation

## Modes
- `live` — Real `kind-noctua` cluster + real LLM provider
- `sim` — Stateful simulated cluster (no Docker required; clearly labelled `SIM`)
- `replay` — Recorded LLM fixtures (no API key required)

## Quick Start (Stage 0 Scaffold)
Stage 0 sets up the monorepo scaffold, `policy.yaml`, pinned dependencies, and pre-commit secret scanning. Run `make test` once Stage 1 tests are added.
