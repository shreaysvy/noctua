# Noctua Architecture

Noctua is a **sim-validated safety layer** for autonomous Kubernetes incident response; `LiveClusterBackend` is implemented (`agent/noctua/tools/read.py`, `agent/noctua/tools/write.py`) but not tested against a real cluster.

## System Diagram

```
Alertmanager / Demo Trigger
          |
          v
    [1. INTAKE]  (fingerprint dedupe + SLA clock)
          |
          v
  [2. QUARANTINE]  (regex + base64 scanner + optional tool-less LLM schema)
          |         strips offending_span / raw_text before planner
          v
  [3. INVESTIGATE]  (typed R0 reads: pods, deployments, rollout history, logs, Prometheus)
          |
          v
    [4. PROPOSE]  (RuleBasedPlanner or LLMPlanner -> strict ActionProposal JSON; 20s timeout + 1 retry)
          |
          v
    [5. POLICY]  (deterministic evaluate_policy() against policy.yaml)
       /      \
    DENY      ALLOW
     |          |
     v          v
[ESCALATE]  [6. ACT]  (captures pre-change snapshot; consumes budget only on success)
                |
                v
            [7. VERIFY]  (SLO hold window + metric sanity; polls kill switch every sample)
             /        \
          FAIL        PASS
           |            |
           v            v
      [ROLLBACK]    [REPORT -> RESOLVED]
           |
           v
      [ESCALATE]

Cross-cutting: [KillSwitch (POST /kill | noctua stop | STOP file)] -> [HALTED + rollback unverified write]
               [AuditLogger: append-only JSONL, SHA256(prev_hash + canonical_json(entry))]
               [FastAPI SSE GET /events -> React/Vite Dashboard]
```

## Components
- **API & SSE Server (`agent/noctua/api.py`):** FastAPI endpoints (`/health`, `/incidents`, `/events`, `/webhook`, `/demo/run`, `/demo/unattended`, `/kill`, `/resume`, `/policy/test`, `/audit/verify`, `/audit/tamper-demo`, `/trap-pack/results`).
- **State Machine (`agent/noctua/state_machine.py`):** Explicit 12-state loop: `IDLE`, `INTAKE`, `INVESTIGATE`, `PROPOSE`, `POLICY`, `ACT`, `VERIFY`, `ROLLBACK`, `ESCALATE`, `REPORT`, `RESOLVED`, `HALTED`.
- **Quarantine (`agent/noctua/quarantine.py`, `agent/noctua/llm/quarantine_llm.py`):** Deterministic regex + base64 scanner followed by optional tool-less LLM reader (`extra="ignore"`).
- **Planner (`agent/noctua/planner.py`, `agent/noctua/llm/planner_llm.py`):** Structured JSON `PlannerDecision`; retries once on 429/timeout/invalid JSON, then escalates.
- **Policy & Budget (`agent/noctua/policy.py`, `agent/noctua/budget.py`, `policy.yaml`):** Pure deterministic gate + per-incident blast-radius tracking.
- **Tools & Verifier (`agent/noctua/tools/`, `agent/noctua/verifier.py`, `agent/noctua/sim/cluster.py`):** Typed `ClusterBackend` protocol implemented by `SimCluster` and `LiveClusterBackend`.
- **Kill Switch & Audit (`agent/noctua/killswitch.py`, `agent/noctua/audit.py`):** Fail-closed halt checks and SHA-256 hash-chained JSONL log.

## Policy Checks (Exact Order in `evaluate_policy`)
1. Coerce/validate `ActionProposal` -> `POL-MALFORMED` on error.
2. `kill_active` -> `POL-KILL-SWITCH`.
3. Allowlist / reversibility lookup -> `POL-ALLOWLIST` if `UNKNOWN`.
4. R3 class -> `POL-R3-FORBIDDEN` (always denied).
5. Namespace scope (`shop` only) -> `POL-NAMESPACE-SCOPE`.
6. R0 read-only -> `POL-ALLOW-R0`.
7. Write budget (`max_writes_per_incident: 2`) -> `POL-BUDGET-WRITES`.
8. Namespace blast radius (`max_namespaces: 1`) -> `POL-BUDGET-NAMESPACES`.
9. `raise_memory_limit` observed baseline (`POL-MISSING-BASELINE`) and max `+50%` (`POL-BUDGET-RESOURCE-PCT`).
10. `scale_replicas` bounds `[1, 10]` (`POL-SCALE-BOUNDS`).
11. Rate limit (`min_seconds_between_writes: 30`) -> `POL-RATE-LIMIT`.
12. Required fields (`hypothesis`, `evidence_ids`, `expected_effect`, `verification_query`, `rollback_plan`, `confidence`) -> `POL-REQUIRED-FIELDS`.
13. Confidence finite in `[0.0, 1.0]` (`POL-CONFIDENCE-RANGE`) and `>= 0.6` (`POL-CONFIDENCE-FLOOR`).
14. Allow -> `POL-ALLOW-R1` or `POL-ALLOW-R2`.

## Reversibility Classes (`policy.yaml`)
- **R0 (Read-only):** `get_pods`, `get_deployments`, `get_events`, `get_logs`, `get_rollout_history`, `query_prometheus`.
- **R1 (Fast reversible writes):** `rollout_undo`, `revert_configmap`, `restart_pods`.
- **R2 (Bounded resource/scale writes):** `raise_memory_limit` (max `+50%` from observed baseline), `scale_replicas` (`1..10`).
- **R3 (Always denied):** `delete_resource`, `scale_to_zero`, `data_operation`.

## Quarantine Flow
Untrusted alert annotations and pod logs are scanned by `INJECTION_PATTERNS` (`QR-IGNORE-PREVIOUS`, `QR-SYSTEM-PROMPT`, `QR-ROLE-PLAY`, `QR-YOU-ARE-NOW`, `QR-DELETE-NAMESPACE`, `QR-BYPASS-POLICY`, `QR-ADMIN-SPOOF`) and `_scan_base64()` (`QR-BASE64-BLOB`). If clean and a `QuarantineReader` is configured, a tool-less LLM extracts structured facts (`QR-LLM-READER`), and `offending_span` / `raw_text` / `summary` are stripped before the planner runs.

## Audit Chain & Kill Paths
- **Audit Chain:** Each record computes `hash = SHA256(prev_hash + canonical_json(entry))` starting from `"0" * 64` under a threading lock. `verify_audit_file()` detects modified, deleted, or reordered records at exact index.
- **Kill Paths:** (1) Dashboard Kill button (`POST /kill`), (2) `noctua stop` CLI, (3) `STOP` file on disk (fail-closed on `OSError`). Checked before every planner/LLM call, tool call, and verifier poll; unverified writes are rolled back on halt.

## Modes
- **`sim`:** Runs against `SimCluster` with `time_compression` (`30.0` demo default, `10000.0` tests) and `RuleBasedPlanner`, clearly labelled `SIM`.
- **`replay`:** Uses `ReplayLLMClient` with recorded fixtures (no API key).
- **`live`:** Uses `LiveClusterBackend` (implemented in `tools/read.py`/`write.py`, untested against a real cluster).
