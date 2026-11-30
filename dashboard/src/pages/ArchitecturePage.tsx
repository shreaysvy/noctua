import { useState } from "react";

export function ArchitecturePage() {
  const [imgMissing, setImgMissing] = useState(false);
  const stages = [
    "1. Alertmanager Webhook / Demo Trigger -> INTAKE (dedupe + SLA clock)",
    "2. Quarantine Reader (deterministic regex/base64 + tool-less LLM schema)",
    "3. Typed R0 Read Tools (pods, deployments, rollout history, Prometheus)",
    "4. Planner (structured JSON proposal or escalation, 20s timeout + 1 retry)",
    "5. Deterministic Policy Engine (kill, allowlist, R3 deny, shop scope, budget, 30s rate limit, 0.6 confidence)",
    "6. Actuator (captures pre-change snapshot before write; consumes budget only on success)",
    "7. SLO Verifier (hold window; auto-rollback from snapshot on breach or NaN/missing metrics)",
    "8. SHA-256 Hash-Chained Audit Log + SSE Stream + 3-Path Kill Switch",
  ];

  return (
    <div className="p-6 max-w-5xl mx-auto space-y-6 font-sans">
      <header className="border-b border-dark-outline pb-4">
        <h1 className="font-headline text-2xl font-semibold">System Architecture</h1>
        <p className="text-sm text-dark-on-surface-muted mt-1">
          Investigate, act inside a deterministic envelope, verify against SLOs, or roll back.
        </p>
      </header>

      <figure className="bg-deep-navy border border-dark-outline rounded-lg p-4 space-y-4">
        {!imgMissing ? (
          <img
            src="/architecture.png"
            alt="Noctua System Architecture"
            onError={() => setImgMissing(true)}
            className="w-full rounded border border-dark-outline-subtle"
          />
        ) : (
          <div className="bg-dark-surface-container-low border border-dark-outline-subtle rounded p-6 text-center text-xs text-dark-on-surface-muted">
            Place <span className="font-mono">docs/architecture.png</span> (or{" "}
            <span className="font-mono">dashboard/public/architecture.png</span>) to display the diagram here.
          </div>
        )}
        <figcaption>
          <ol className="space-y-1.5 font-mono text-xs text-dark-on-surface-muted">
            {stages.map((s) => (
              <li key={s}>{s}</li>
            ))}
          </ol>
        </figcaption>
      </figure>
    </div>
  );
}
