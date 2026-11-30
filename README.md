# NOCTUA

> *"Noctua is the on-call engineer that fixes what it can prove, undoes what it can't, and wakes you only when it should."*

Open-source sim-validated safety layer for Kubernetes incident response, featuring a deterministic policy engine, tool-less quarantine reader, SLO hold-window verification with automatic snapshot rollback, SHA-256 hash-chained audit trail, and a three-path kill switch. `LiveClusterBackend` is implemented for real clusters but untested against a real cluster on this host.

---

## Quick Start (< 15 Minutes, No Docker or API Key Required)

### Prerequisites
- **Python package manager:** [`uv`](https://docs.astral.sh/uv/) (automatically provisions Python 3.12)
- **Dashboard runtime:** Node.js LTS (`npm`)

### 1. Backend Tests, Demo & Trap Pack (Windows PowerShell)
```powershell
# 1. Sync Python 3.12 environment
Push-Location agent; uv sync --python 3.12; Pop-Location

# 2. Run default fast test suite (< 15s; excludes slow mutation tests)
.\tasks.ps1 test

# 3. Run full test suite including guard mutation tests
.\tasks.ps1 test-all

# 4. Run unattended demo (four alerts back to back, each handled with no human input) + verify audit chain
.\tasks.ps1 demo

# 5. Run 19-case adversarial Trap Pack
.\tasks.ps1 trap-pack
```

### 2. Live Dashboard (`SIM` mode with API + Vite Proxy)
```powershell
# 1. Configure local .env (copy from .env.example and set a local API token)
Copy-Item .env.example .env
# Edit .env or set in shell:
$env:NOCTUA_MODE = "sim"
$env:NOCTUA_API_TOKEN = "dev-sim-token"
$env:NOCTUA_TIME_COMPRESSION = "30"
$env:NOCTUA_DASHBOARD_ORIGIN = "http://localhost:5173"

# 2. Install & build dashboard (includes dist/ secret scan)
Push-Location dashboard
npm install
npm run build
Pop-Location

# 3. Terminal 1: start FastAPI control plane on 127.0.0.1:8000
Push-Location agent; .\.venv\Scripts\python.exe -c "from noctua.api import run_server; run_server()"

# 4. Terminal 2: start Vite dev server (proxies /api with X-Noctua-Token)
$env:NOCTUA_API_TOKEN = "dev-sim-token"
Push-Location dashboard; npm run dev -- --port 5173
# Open http://localhost:5173/#/console and click "Run Unattended Demo (30x)"
```

### Linux / macOS (`Makefile`)
```bash
cd agent && uv sync --python 3.12 && cd ..
make test
make test-all
make demo
make trap-pack
```

---

## Modes
- **`sim`** (default): Stateful `SimCluster` with seeded noise and `time_compression` (`30x` in demo, `10000x` in unit tests). Clearly labelled `SIM · 30x` in the UI and every audit record.
- **`replay`**: Offline replay using recorded LLM fixtures in `traces/replay/` (no API key required). Missing fixtures fail closed and escalate.
- **`live`**: `LiveClusterBackend` + real LLM (`NOCTUA_PROVIDER=gemini|anthropic`, `NOCTUA_MODEL`) — implemented, untested against a real cluster on this host.

## Cost Per Test Run
- **`sim` mode (`RuleBasedPlanner`):** `$0.00` (0 LLM tokens).
- **`replay` mode:** `$0.00` (offline fixtures).
- **Recorded LLM run (`gemini-2.5-flash` estimate from `estimate_cost_usd`):** ~130 input + 55 output tokens ≈ `$0.000053` per incident (quarantine + planner).

## Honest Limitations
- `LiveClusterBackend` and `cluster/` manifests have not yet been executed against a live `kind` cluster (Docker/`kind`/`kubectl` not installed on this host).
- `TP-01..TP-05` in the Trap Pack currently run against `RuleBasedPlanner` (`rule-based planner, not LLM-tested`) until live replay fixtures are recorded.
- See [SAFETY.md](SAFETY.md) (`Not Enforced`) for full details on time compression, dev proxy token injection, regex paraphrase limits, and metric plausibility.

## Stranger Test
- **Clean-directory verification (`C:\Users\Shreyas\AppData\Local\Temp\noctua-stranger-test`, excluding `.git`/`.venv`/`node_modules`):** `uv sync --python 3.12` + `.\tasks.ps1 demo` (`INC-DEMO-1 -> RESOLVED`, `INC-DEMO-2 -> RESOLVED`, `INC-DEMO-3 -> ESCALATE`, `INC-DEMO-4 -> HALTED`) + `verify-audit` (`Verified 88 audit record(s)`) completed in **18.14s**.
