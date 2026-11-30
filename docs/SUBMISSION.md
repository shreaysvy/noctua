# Noctua — Hackathon Submission Summary

> **"The on-call engineer that fixes what it can prove, undoes what it can't, and wakes you only when it should."**

- **Track:** Developer Workflow
- **Status:** Sim-validated safety layer; `LiveClusterBackend` is implemented (`agent/noctua/tools/read.py`, `agent/noctua/tools/write.py`) but not tested against a real cluster. No real-model run recorded (`.env` not present).

## Problem
On-call engineers face constant alert noise, untrusted text in alert annotations and pod logs (prompt-injection surface), and brittle automation that either spams humans or executes unverified, irreversible cluster writes.

## What Noctua Does
Noctua runs an explicit 12-state incident-response loop (`agent/noctua/state_machine.py`):
`INTAKE -> INVESTIGATE (R0 reads + quarantine) -> PROPOSE (structured JSON) -> POLICY (deterministic gate) -> ACT (snapshot-before-write) -> VERIFY (SLO hold window + auto-rollback) -> REPORT (SHA-256 hash-chained audit trail)`.

## Judging Criteria Mapping

| Criterion | How Noctua Delivers | Enforcing File(s) | Proving Test(s) |
|---|---|---|---|
| **Autonomy (30%)** | Runs incidents end-to-end without human clicks, including a 4-scenario unattended sequence (`POST /demo/unattended`) | `agent/noctua/state_machine.py`, `agent/noctua/api.py` | `agent/tests/test_stage4_mvp.py`, `agent/tests/test_llm_and_scenarios.py` |
| **Usefulness (25%)** | Typed remediation (`rollout_undo`, `revert_configmap`, `restart_pods`, `raise_memory_limit`, `scale_replicas`), SLO hold-window verification, and MD/JSON/JSONL incident reports | `agent/noctua/tools/write.py`, `agent/noctua/verifier.py`, `agent/noctua/reporter.py` | `agent/tests/test_verifier_and_sim.py` |
| **Reliability (20%)** | Retry-once + escalate on 429/timeout/malformed JSON; metric sanity rejects `NaN`/`None`/`inf`/`bool`/negative; snapshot rollback on verify failure; 19-case Trap Pack + 7 mutation checks | `agent/noctua/llm/planner_llm.py`, `agent/noctua/trap_pack/harness.py` | `agent/tests/test_llm_and_scenarios.py`, `agent/tests/test_trap_pack_mutations.py` |
| **Engineering (15%)** | Python 3.12 + Pydantic v2 + FastAPI/SSE + React/TS/Tailwind dashboard; pinned dependencies; pre-commit `gitleaks` hook; 87 fast tests + 7 slow mutation tests | `agent/pyproject.toml`, `.githooks/pre-commit`, `tasks.ps1`, `Makefile` | `.\tasks.ps1 test`, `.\tasks.ps1 test-all` |
| **Demo (10%)** | One-click `Run Unattended Demo (30x)` in `#/console` streams typed timeline cards, Recharts error-rate vs 1% SLO chart, `#/safety` policy tester, and `#/audit` tamper demo | `dashboard/src/pages/ConsolePage.tsx`, `SafetyPage.tsx`, `AuditPage.tsx` | `npm run build` (`check-bundle.mjs` secret scan) |

## Four Safety Bonuses

| Bonus | Guarantee | Enforcing File(s) | Proving Test(s) |
|---|---|---|---|
| **Guardrails** | Deterministic `policy.yaml` gate (kill flag, allowlist, R3 deny, `shop` scope, 2-write / +50% memory / 1-namespace budget, 30s rate limit, required fields, `0.6` confidence floor) + tool-less quarantine | `policy.yaml`, `agent/noctua/policy.py`, `agent/noctua/budget.py`, `agent/noctua/quarantine.py` | `test_policy.py`, `test_budget.py`, `test_quarantine.py`, `test_trap_pack_mutations.py` |
| **Live Monitoring** | SSE stream (`GET /events`) of every state transition, metric sample, policy verdict, action, and rollback tagged with `mode` and `time_compression` | `agent/noctua/api.py`, `dashboard/src/pages/ConsolePage.tsx` | `test_stage4_mvp.py` |
| **Kill Switch** | 3 paths (Dashboard `POST /kill`, `noctua stop` CLI, `STOP` file) checked before every planner/LLM call, tool call, and verifier poll; fail-closed on I/O error; rolls back unverified writes | `agent/noctua/killswitch.py`, `agent/noctua/cli.py`, `agent/noctua/verifier.py` | `test_killswitch.py`, `test_verifier_and_sim.py`, `test_stage4_mvp.py` |
| **Audit Trail** | Thread-safe append-only JSONL with `SHA256(prev_hash + canonical_json(entry))`; `verify_audit_file()` detects tampering/reordering at exact index | `agent/noctua/audit.py`, `agent/noctua/reporter.py` | `test_audit.py` |
