# NOCTUA Safety Envelope

This document tracks each safety pillar: the guarantee, the enforcing module, and the test that proves it.

## 1. Guardrails
- **Guarantee:** Deterministic policy engine (`policy.yaml`) gates every proposed write action in strict check order: kill flag, tool allowlist, reversibility class (`R3` always denied), namespace scope (`shop` only), blast-radius budget (max 2 writes, +50% resources, 1 namespace, replica bounds 1..10), 30s write rate limit, required structured fields, and 0.6 confidence floor. Untrusted text passes through a deterministic regex + base64 injection scanner (`quarantine.py`) with a tool-less `QuarantineReader` interface.
- **Enforced by:** [policy.yaml](policy.yaml), [agent/noctua/policy.py](agent/noctua/policy.py), [agent/noctua/budget.py](agent/noctua/budget.py), [agent/noctua/quarantine.py](agent/noctua/quarantine.py).
- **Proven by:** [agent/tests/test_policy.py](agent/tests/test_policy.py), [agent/tests/test_budget.py](agent/tests/test_budget.py), [agent/tests/test_quarantine.py](agent/tests/test_quarantine.py) (19/19 tests passing).

## 2. Live Monitoring
- **Guarantee:** Every observation, policy verdict, action, SLO probe, and incident state transition is streamed via SSE to the live dashboard with explicit `LIVE` / `SIM` / `REPLAY` mode badges and live token/step counters.
- **Enforced by:** Pending Stage 4 (FastAPI SSE) and Stage 5 (Dashboard).
- **Proven by:** Pending Stage 4/5 verification.

## 3. Kill Switch
- **Guarantee:** Three independent halt paths (dashboard press-and-hold button, `noctua stop` CLI, `STOP` file) checked before every LLM call and every tool call. Hard kill rolls back unverified changes and revokes the agent's `RoleBinding`.
- **Enforced by:** [agent/noctua/killswitch.py](agent/noctua/killswitch.py) and [agent/noctua/cli.py](agent/noctua/cli.py) (`STOP` file, in-memory flag, `noctua stop`). Dashboard button & RoleBinding revocation pending Stages 4–5.
- **Proven by:** [agent/tests/test_killswitch.py](agent/tests/test_killswitch.py).

## 4. Audit Trail
- **Guarantee:** Append-only JSONL log with SHA-256 hash chaining (`SHA256(prev_hash + canonical_json(entry))`) and tamper detection at exact entry index via `noctua verify-audit`.
- **Enforced by:** [agent/noctua/audit.py](agent/noctua/audit.py) and [agent/noctua/cli.py](agent/noctua/cli.py).
- **Proven by:** [agent/tests/test_audit.py](agent/tests/test_audit.py).

## Not Enforced (Honest Status — Stage 1)
- **Live cluster & tools:** Kubernetes RBAC, `kind` cluster, real read/write tools, and SLO verifier are not yet implemented (Stages 2–3).
- **LLM loop & SSE:** Model adapters, planner, state machine, `POST /kill` RoleBinding revocation, and SSE streaming are not yet implemented (Stage 4).
- **LLM quarantine reader:** `QuarantineReader` protocol is defined, but the tool-less LLM reader adapter is not yet plugged in (Stage 4); deterministic regex + base64 scanning is active.
- **Dashboard & Trap Pack:** Not yet implemented (Stages 5–6).
