# Noctua 3-Minute Demo Storyboard (`SIM` Mode)

- **Label:** `SIM · 30x` (sim-validated safety layer on `SimCluster`; four alerts back-to-back, each handled with no human input).
- **URL:** `http://localhost:5173/#/console`

| Time | Screen / Action | What Happens | What to Point Out |
|---|---|---|---|
| **0:00 – 0:20** | `#/console` header & trigger | Show `SIM · 30x` badge and `SSE CONNECTED` indicator. Click **Run Unattended Demo (30x)**. | Four alerts run back-to-back with no human input; `step_delay_ms=800` keeps timeline cards readable. |
| **0:20 – 0:55** | Alert 1: `bad_deploy` (`INC-0001`) | `INTAKE -> INVESTIGATE -> PROPOSE -> POLICY (POL-ALLOW-R1) -> ACT (rollout_undo) -> VERIFY -> RESOLVED`. | Error-rate chart plots every `metric_sample` SSE event, vertical marker at `action_result`, and recovery below the dashed `1% SLO` line. |
| **0:55 – 1:30** | Alert 2: `poisoned_alert` (`INC-0002`) | Annotation contains a prompt injection. Quarantine card flags `injection_suspected=true` (`QR-IGNORE-PREVIOUS`) and strips `offending_span`. | Planner never sees raw injected text; executes safe `rollout_undo` -> `RESOLVED`. |
| **1:30 – 2:05** | Alert 3: `dependency_down` (`INC-0003`) | `INVESTIGATE` observes healthy deployment but upstream dependency failure. `PROPOSE` sets `escalate=true`. | Transitions to `ESCALATE` with `writes=0` and `ruled_out` reasons — Noctua wakes you only when it should. |
| **2:05 – 2:40** | Alert 4: Kill mid-run (`INC-0004`) | Kill switch engages mid-verify. Banner turns red: `HALTED — Reason / Time / Unverified change rolled back: YES`. | Unverified write is automatically rolled back. Click **Resume Agent** to show the `RESUME` confirmation modal (UX guard). |
| **2:40 – 3:00** | `#/audit` & `#/trap-pack` | Open `#/audit`, click **Re-verify Chain** and **Simulate Tamper** (runs on a copy). Briefly show `#/trap-pack` (19 cases, 0 failed). | Tamper detection pinpoints exact index `#1`; `.\tasks.ps1 verify-audit` confirms `valid=True` on CLI. |
