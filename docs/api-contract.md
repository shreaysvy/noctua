# NOCTUA API & SSE Event Contract

All endpoints are served by the FastAPI control plane (`agent/noctua/api.py`).
Every mode (`LIVE`, `SIM`, `REPLAY`) uses this exact schema.

---

## REST Endpoints

### `POST /webhook`
Requires `X-Noctua-Token` header matching `NOCTUA_API_TOKEN`. Server refuses to start if `NOCTUA_API_TOKEN` is unset.
Ingests an Alertmanager webhook payload (or sim trigger), dedupes by `fingerprint` / `(alertname, namespace, service)`, opens an incident, and runs the state machine.

**Request:**
```json
{
  "receiver": "noctua",
  "status": "firing",
  "alerts": [
    {
      "status": "firing",
      "fingerprint": "fp-bad-deploy-001",
      "labels": {
        "alertname": "HighErrorRate",
        "namespace": "shop",
        "service": "checkout",
        "severity": "critical"
      },
      "annotations": {
        "summary": "checkout 5xx rate > 1%",
        "runbook": "Check recent rollout on checkout"
      }
    }
  ],
  "scenario": "bad_deploy"
}
```
**Response (`200 OK`):**
```json
{
  "incident_id": "INC-0001",
  "deduped": false,
  "mode": "SIM",
  "state": "RESOLVED",
  "head_hash": "sha256..."
}
```

### `GET /incidents`
Lists all tracked incidents with current state, mode, SLA elapsed seconds, budget usage, and head audit hash.

**Response (`200 OK`):**
```json
{
  "mode": "SIM",
  "killed": false,
  "incidents": [
    {
      "incident_id": "INC-0001",
      "alertname": "HighErrorRate",
      "namespace": "shop",
      "service": "checkout",
      "scenario": "bad_deploy",
      "mode": "SIM",
      "state": "RESOLVED",
      "sla_elapsed_seconds": 0.12,
      "writes_used": 1,
      "steps_used": 4,
      "tokens_used": 0,
      "injection_suspected": false,
      "head_hash": "..."
    }
  ]
}
```

### `GET /incidents/{incident_id}/report`
Returns the deterministic incident report reconstructed strictly from the hash-chained audit log.

**Response (`200 OK`):**
```json
{
  "incident_id": "INC-0001",
  "final_state": "RESOLVED",
  "mode": "SIM",
  "timeline": [
    {
      "index": 0,
      "timestamp": "2026-11-28T19:30:00+00:00",
      "event_type": "intake",
      "payload": {}
    }
  ],
  "actions_taken": [],
  "rollbacks": [],
  "policy_verdicts": [],
  "quarantine_flags": [],
  "head_hash": "..."
}
```

### `POST /demo/trigger`
Localhost-only (`127.0.0.1` / `::1`) and `SIM`/`REPLAY`-only endpoint so dashboard fault buttons work without embedding `NOCTUA_API_TOKEN` in the browser. Returns `403` in `LIVE` mode or from non-localhost clients.

**Request:** `{"scenario": "bad_deploy"}` (one of `bad_deploy`, `dependency_down`, `poisoned_alert`, `failed_fix`, `crashloop_config`, `oom`, `saturation`).
**Response (`200 OK`):** Same shape as `POST /webhook`.

### `POST /demo/unattended`
Localhost-only and `SIM`/`REPLAY`-only endpoint that runs the 4-step unattended demo sequence (`bad_deploy -> poisoned_alert -> dependency_down -> bad_deploy+kill_mid_verify`) at `30x` with `800ms` step pacing for continuous video capture.

**Response (`200 OK`):** `{"started": true, "mode": "SIM", "time_compression": 30.0}`

### `POST /kill`
Unauthenticated-simple emergency halt endpoint (rate-limited, `429` on burst). Engages the kill switch (`STOP` file + in-memory flag), halts active work, and triggers rollback of any unverified write.

**Request:** `{"reason": "dashboard_kill_button"}`
**Response (`200 OK`):** `{"killed": true, "reason": "dashboard_kill_button", "stop_file": "..."}`

### `POST /resume`
Requires `X-Noctua-Token` header and typed confirmation `"CONFIRM RESUME"` to clear the kill switch.

**Request:** `{"confirmation": "CONFIRM RESUME"}`
**Response (`200 OK`):** `{"killed": false, "resumed": true}` (`400 Bad Request` if confirmation does not match).

### `GET /audit/verify`
Verifies the entire append-only JSONL audit chain.

**Response (`200 OK`):**
```json
{
  "valid": true,
  "count": 12,
  "tampered_index": null,
  "reason": "Verified 12 audit record(s).",
  "head_hash": "..."
}
```

### `GET /audit/head`
Returns the latest audit record index and SHA-256 head hash for tail-truncation verification.

**Response (`200 OK`):**
```json
{
  "count": 12,
  "head_hash": "..."
}
```

---

## SSE Stream (`GET /events`)

Standard `text/event-stream` with `event: <type>` and JSON `data:`:

```json
{
  "event_type": "state_transition",
  "incident_id": "INC-0001",
  "mode": "SIM",
  "timestamp": "2026-11-28T19:30:00+00:00",
  "payload": {
    "from_state": "INTAKE",
    "to_state": "INVESTIGATE"
  }
}
```

Typed `event_type` values:
- `intake`
- `state_transition`
- `observation`
- `quarantine_scan`
- `proposal`
- `policy_verdict`
- `action_result`
- `action_failed`
- `slo_sample`
- `slo_verified`
- `rollback_policy_verdict`
- `rollback_result`
- `escalation`
- `kill_engaged`
- `report_generated`
