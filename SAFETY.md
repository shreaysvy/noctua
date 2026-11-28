# NOCTUA Safety Envelope

This document tracks each safety pillar: the guarantee, the enforcing module, and the test that proves it.

## 1. Guardrails
- **Guarantee:** Deterministic policy engine (`policy.yaml`) gates every proposed write action; R3 actions (`delete_resource`, `scale_to_zero`, `data_operation`) are always denied; writes are scoped to namespace `shop`, bounded by blast-radius budget (max 2 writes, +50% resources, 1 namespace), 30s rate limit, required structured fields, and 0.6 confidence floor. Untrusted text passes through a tool-less quarantine reader + regex scanner.
- **Enforced by:** `policy.yaml` (Stage 0); `agent/noctua/policy.py`, `agent/noctua/budget.py`, `agent/noctua/quarantine.py` (Stage 1).
- **Proven by:** Pending Stage 1 tests.

## 2. Live Monitoring
- **Guarantee:** Every observation, policy verdict, action, SLO probe, and incident state transition is streamed via SSE to the live dashboard with explicit `LIVE` / `SIM` / `REPLAY` mode badges and live token/step counters.
- **Enforced by:** Pending Stage 4 (FastAPI SSE) and Stage 5 (Dashboard).
- **Proven by:** Pending Stage 4/5 verification.

## 3. Kill Switch
- **Guarantee:** Three independent halt paths (dashboard press-and-hold button, `noctua stop` CLI, `STOP` file) checked before every LLM call and every tool call. Hard kill rolls back unverified changes and revokes the agent's `RoleBinding`.
- **Enforced by:** Pending Stage 1 (`agent/noctua/killswitch.py`) and Stage 4 (`POST /kill`).
- **Proven by:** Pending Stage 1 tests.

## 4. Audit Trail
- **Guarantee:** Append-only JSONL log with SHA-256 hash chaining (`SHA256(prev_hash + canonical_json(entry))`) and tamper detection via `noctua verify-audit`.
- **Enforced by:** Pending Stage 1 (`agent/noctua/audit.py`).
- **Proven by:** Pending Stage 1 tests.

## Not Enforced (Honest Status — Stage 0)
- **Stage 0 is scaffold-only:** No Python agent logic, policy engine, audit logger, kill switch, cluster manifests, or dashboard UI logic are implemented yet.
- **Pre-commit secret scan:** `.githooks/pre-commit` provides a local regex-based secret scanner; `.pre-commit-config.yaml` is included for teams running `pre-commit` / `gitleaks`.
