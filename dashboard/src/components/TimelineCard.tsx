import { StreamEvent } from "../api/client";

function formatEventTitle(type: string): string {
  const map: Record<string, string> = {
    intake: "Alert Intake",
    state_transition: "State Transition",
    observation: "Cluster Observation",
    quarantine_scan: "Quarantine Reader Scan",
    proposal: "Planner Proposal",
    policy_verdict: "Deterministic Policy Verdict",
    action_result: "Typed Action Executed",
    action_failed: "Typed Action Failed",
    metric_sample: "SLO Hold-Window Sample",
    slo_verified: "SLO Hold Window Verified",
    rollback_policy_verdict: "Rollback Policy Verdict",
    rollback_result: "Automatic Snapshot Rollback",
    escalation: "Escalated to On-Call",
    kill_engaged: "Kill Switch Engaged",
    report_generated: "Incident Report Sealed",
  };
  return map[type] ?? type;
}

export function TimelineCard({ ev }: { ev: StreamEvent }) {
  const p = ev.payload;

  const renderBody = () => {
    switch (ev.event_type) {
      case "state_transition":
        return (
          <p className="text-xs text-dark-on-surface-muted">
            Transitioned from <span className="text-mist font-medium">{String(p.from_state)}</span> to{" "}
            <span className="text-amber font-medium">{String(p.to_state)}</span>
          </p>
        );

      case "observation":
        return (
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 text-xs">
            <div>
              <span className="text-dark-on-surface-muted">Pods: </span>
              <span className="font-mono tabular-nums">{String(p.pods ?? "-")}</span>
            </div>
            <div>
              <span className="text-dark-on-surface-muted">Error Rate: </span>
              <span className="font-mono tabular-nums">
                {typeof p.error_rate === "number" ? `${(p.error_rate * 100).toFixed(2)}%` : "-"}
              </span>
            </div>
            <div>
              <span className="text-dark-on-surface-muted">p95 Latency: </span>
              <span className="font-mono tabular-nums">
                {typeof p.p95_latency_s === "number" ? `${p.p95_latency_s.toFixed(3)}s` : "-"}
              </span>
            </div>
            <div>
              <span className="text-dark-on-surface-muted">Restarts: </span>
              <span className="font-mono tabular-nums">{String(p.pod_restarts ?? 0)}</span>
            </div>
          </div>
        );

      case "quarantine_scan": {
        const flagged = Boolean(p.injection_suspected);
        return (
          <div className="space-y-1.5 text-xs">
            <div className="flex items-center gap-2">
              <span className="text-dark-on-surface-muted">Source: {String(p.source)}</span>
              <span
                className={`px-2 py-0.5 rounded-sm font-mono text-[11px] border ${
                  flagged
                    ? "bg-amber-tint border-amber/50 text-amber"
                    : "bg-green-tint border-moss-green/40 text-moss-green"
                }`}
              >
                {flagged ? `INJECTION FLAGGED (${String(p.matched_rule ?? "QR")})` : "CLEAN"}
              </span>
            </div>
            {flagged && p.offending_span ? (
              <div className="bg-amber-tint/60 border border-amber/40 rounded px-2.5 py-1.5 font-mono text-[11px] text-amber">
                Stripped span: {String(p.offending_span)}
              </div>
            ) : null}
          </div>
        );
      }

      case "proposal": {
        const prop = (p.proposal as Record<string, unknown> | null) ?? null;
        if (p.escalate || !prop) {
          return (
            <div className="text-xs space-y-1">
              <div className="text-amber font-medium">Planner recommended escalation</div>
              <div className="text-dark-on-surface-muted">{String(p.escalation_reason ?? "")}</div>
            </div>
          );
        }
        const evIds = Array.isArray(prop.evidence_ids) ? prop.evidence_ids.join(", ") : "";
        return (
          <div className="text-xs space-y-1.5">
            <div className="font-medium text-mist">{String(prop.hypothesis ?? "")}</div>
            <div className="flex flex-wrap gap-3 text-dark-on-surface-muted">
              <span>
                Tool: <span className="font-mono text-mist">{String(prop.tool)}</span>
              </span>
              <span>
                Confidence:{" "}
                <span className="font-mono text-mist tabular-nums">
                  {typeof prop.confidence === "number" ? `${(prop.confidence * 100).toFixed(0)}%` : "-"}
                </span>
              </span>
              <span>
                Evidence: <span className="font-mono">{evIds}</span>
              </span>
            </div>
            <div className="text-dark-on-surface-muted">
              Expected: {String(prop.expected_effect ?? "")} · Query:{" "}
              <span className="font-mono">{String(prop.verification_query ?? "")}</span>
            </div>
            <div className="text-dark-on-surface-muted">
              Rollback plan: {String(prop.rollback_plan ?? "")}
            </div>
          </div>
        );
      }

      case "policy_verdict":
      case "rollback_policy_verdict": {
        const allow = p.verdict === "ALLOW";
        return (
          <div className="text-xs space-y-1">
            <div className="flex flex-wrap items-center gap-2">
              <span
                className={`px-2 py-0.5 rounded-sm font-mono text-[11px] border ${
                  allow
                    ? "bg-green-tint border-moss-green/50 text-moss-green"
                    : "bg-red-tint border-signal-red/60 text-signal-red"
                }`}
              >
                {String(p.verdict)} · {String(p.rule_id)}
              </span>
              <span className="font-mono text-dark-on-surface-muted">{String(p.tool ?? "")}</span>
            </div>
            <div className="text-dark-on-surface-muted">{String(p.reason ?? "")}</div>
          </div>
        );
      }

      case "action_result":
        return (
          <div className="text-xs space-y-1">
            <div>
              Executed <span className="font-mono text-amber">{String(p.tool)}</span> on{" "}
              <span className="font-mono">{String(p.namespace)}/{String(p.target)}</span>{" "}
              <span className="font-mono text-dark-on-surface-muted">({String(p.write_id)})</span>
            </div>
            <div className="font-mono text-[11px] text-dark-on-surface-muted">
              Pre-snapshot: {JSON.stringify(p.pre_snapshot)}
            </div>
          </div>
        );

      case "metric_sample":
        return (
          <div className="text-xs flex items-center justify-between">
            <span>
              Phase: <span className="font-medium uppercase">{String(p.phase)}</span> ·{" "}
              <span className="font-mono">{String(p.query)}</span>
            </span>
            <span className="font-mono tabular-nums text-mist">
              {typeof p.error_rate === "number" ? `${(p.error_rate * 100).toFixed(2)}%` : String(p.value)}
            </span>
          </div>
        );

      case "slo_verified":
        return (
          <div className="text-xs text-moss-green font-medium">
            SLO verified across {String(p.samples)} hold-window samples ({String(p.query)})
          </div>
        );

      case "rollback_result":
        return (
          <div className="text-xs space-y-1">
            <div className="text-signal-red font-medium">
              Automatic Rollback Restored Snapshot ({String(p.write_id)})
            </div>
            <div className="font-mono text-[11px] text-dark-on-surface-muted">
              Restored: {JSON.stringify(p.restored_snapshot)}
            </div>
          </div>
        );

      case "escalation":
        return (
          <div className="text-xs space-y-1">
            <div className="text-amber font-medium">Paged On-Call Engineer</div>
            <div className="text-dark-on-surface-muted">{String(p.reason ?? "")}</div>
          </div>
        );

      case "kill_engaged":
        return (
          <div className="text-xs text-signal-red font-medium">
            Kill Switch Triggered ({String(p.reason ?? "")}) · Unverified rollback:{" "}
            {String(Boolean(p.rolled_back))}
          </div>
        );

      case "report_generated":
        return (
          <div className="text-xs text-moss-green">
            Incident report sealed · <span className="font-mono">{String(p.head_hash ?? "").slice(0, 18)}...</span>
          </div>
        );

      default:
        return <div className="text-xs text-dark-on-surface-muted">{String(p.scenario ?? ev.event_type)}</div>;
    }
  };

  return (
    <article className="bg-dark-surface-container-low border border-dark-outline-subtle rounded p-3 space-y-1.5">
      <header className="flex items-center justify-between gap-2">
        <span className="text-xs font-semibold font-sans text-mist">{formatEventTitle(ev.event_type)}</span>
        <span className="font-mono text-[11px] tabular-nums text-dark-on-surface-muted">{ev.timestamp}</span>
      </header>
      {renderBody()}
      <details className="pt-1">
        <summary className="cursor-pointer text-[11px] text-dark-on-surface-muted hover:text-mist select-none">
          Raw JSON
        </summary>
        <pre className="mt-1 font-mono text-[11px] text-dark-on-surface-muted whitespace-pre-wrap break-words bg-ink/60 p-2 rounded">
          {JSON.stringify(ev.payload, null, 2)}
        </pre>
      </details>
    </article>
  );
}
