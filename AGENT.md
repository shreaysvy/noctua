# NOCTUA — Agent Architecture & Stack (Stub)

> **Status:** Stage 0 scaffold only. Agent logic will be documented here as Stages 1–4 are implemented.

## Stack
- **Agent:** Python 3.12, FastAPI + SSE, Pydantic v2, httpx, uvicorn
- **Dashboard:** React 18, TypeScript, Vite, Tailwind CSS, Recharts, lucide-react
- **Cluster:** Local `kind` cluster (`kind-noctua`), Prometheus + Alertmanager, scoped RBAC in namespace `shop`
- **Modes:** `live` (real kind + real LLM), `sim` (simulated cluster, same agent & policy code), `replay` (recorded model responses, no API key)

## Prompts & Models
- Model-agnostic LLM client (Gemini / Anthropic adapters) — to be implemented in Stage 4.
- Tool-less quarantine reader for all untrusted text — to be implemented in Stages 1 & 4.
