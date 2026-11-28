# NOCTUA: agent rules (read before every task)

PROJECT
Noctua is an open-source autonomous on-call agent for Kubernetes incident response, built for the Agentware 72-hour hackathon (judged: Autonomy 30%, Usefulness 25%, Reliability 20%, Engineering 15%, Demo 10%, plus +4 safety bonus for Guardrails, Live Monitoring, Kill Switch, Audit Trail). Judges are production engineers. Penalized: chatbots, hardcoded demos, single-LLM-call-plus-UI, fake kill switches, committed secrets. Pitch: "Noctua is the on-call engineer that fixes what it can prove, undoes what it can't, and wakes you only when it should."
Loop: alert webhook -> intake -> investigate (read tools) -> propose -> deterministic policy engine -> act (scoped RBAC) -> verify against SLO probes -> pass: report / fail: auto-rollback -> escalate. Untrusted text goes through a tool-less quarantine reader. Everything is written to a hash-chained audit log and streamed to a live dashboard with a kill switch.

HARD SAFETY RULES FOR YOU (THE CODING AGENT)
1. Before ANY kubectl, helm or kind command, run `kubectl config current-context` and proceed ONLY if it equals `kind-noctua`. If not, STOP and tell me.
2. Never run commands against any cloud account, remote cluster, or anything outside this folder and the local kind cluster.
3. Never run destructive commands (rm -rf outside this repo, kubectl delete on non-demo namespaces, docker system prune, git push --force) without asking me first.
4. Never write secrets into files that get committed. Keys live only in .env (gitignored). Maintain .env.example with empty values. Add a pre-commit secret scan.
5. Never send messages to real people or real webhooks. The "pager" is a local mock endpoint or a test Discord webhook from .env.
6. Do not add dependencies without listing them and why. Pin versions.

ARCHITECTURE RULES FOR THE CODE
- Python 3.12 agent; explicit small state machine, no heavy agent framework. FastAPI + server-sent events; React + Vite + TypeScript + Tailwind dashboard.
- Model-agnostic LLM client behind an interface (provider chosen by env var; Gemini and Anthropic adapters). Structured JSON output validated with pydantic. On invalid JSON, timeout (20s) or 429: retry once with backoff, then ESCALATE. Never crash.
- Typed tools only. NO raw shell tool for the agent, ever. Read tools are R0. Writes: rollout_undo (R1), revert_configmap (R1), restart_pods (R1), raise_memory_limit (R2, max +50%, within quota), scale_replicas (R2, within min/max). R3 tools (delete_resource, scale_to_zero, data_operation) exist ONLY so the policy engine can demonstrably DENY them.
- Policy engine: pure deterministic function, driven by policy.yaml. Checks in order: kill flag, allowlist, reversibility class (R3 always denied), namespace scope (only `shop`), per-incident blast-radius budget (max 2 writes, +50% resources, 1 namespace), rate limit (1 write per 30s), required fields (hypothesis, evidence IDs, expected effect, verification query, rollback plan, confidence), confidence floor 0.6. Returns {verdict, rule_id, reason, reversibility_class, budget_after}.
- Quarantine reader: all logs, alert annotations, tickets and runbook text go through a tool-less reader returning structured facts plus {injection_suspected, offending_span}. ALWAYS also run a deterministic regex scanner. The planner NEVER sees raw untrusted text.
- Kill switch: three paths (dashboard button, `noctua stop` CLI, STOP file). Checked before EVERY LLM call and EVERY tool call. A hard kill rolls back unverified changes and revokes the agent's RoleBinding. All tested.
- Audit log: append-only JSONL, hash = SHA256(prev_hash + canonical_json(entry)), with a verify command. One record per observation, decision, policy verdict, action, result, kill, report.
- Caps: max 12 steps and a token budget per incident; cost shown live; hard stop on breach.
- Metric sanity: NaN, missing or negative values -> "insufficient evidence" -> escalate.
- Modes: `live` (real kind cluster + real model), `sim` (no Docker; simulated cluster, same agent and policy code, clearly labelled SIM everywhere), `replay` (no API key; recorded model responses).

WORKING STYLE
- Write tests FIRST for the policy engine, audit chain and kill switch; make them pass. Run tests after every stage and show me the output.
- Small, documented modules. No TODOs left behind. Conventional commits, one per logical step.
- Honesty: never fake outputs or hardcode demo results. If something is not implemented, say so in SAFETY.md under "Not enforced".
- At the end of every stage, produce a short report: what was built, tests run, what is not done.
