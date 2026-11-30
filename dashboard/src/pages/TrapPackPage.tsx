import { useEffect, useState } from "react";
import { ShieldAlert, ShieldCheck } from "lucide-react";
import { fetchTrapPackResults, TrapPackResponse } from "../api/client";

export function TrapPackPage() {
  const [data, setData] = useState<TrapPackResponse | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    fetchTrapPackResults()
      .then(setData)
      .catch((e) => setError(e instanceof Error ? e.message : "Failed to load Trap Pack results"));
  }, []);

  return (
    <div className="p-6 max-w-6xl mx-auto space-y-6 font-sans">
      <header className="border-b border-dark-outline pb-4">
        <h1 className="font-headline text-2xl font-semibold flex items-center gap-2">
          <ShieldAlert className="w-6 h-6 text-amber" />
          <span>Adversarial Trap Pack Results</span>
        </h1>
        <p className="text-sm text-dark-on-surface-muted mt-1">
          Results loaded directly from <span className="font-mono">trap-pack-results/</span> via{" "}
          <span className="font-mono">GET /trap-pack/results</span>.
        </p>
      </header>

      {error && (
        <div className="bg-red-tint border border-signal-red rounded p-3 text-xs font-mono">{error}</div>
      )}

      {!data ? (
        <p className="text-xs text-dark-on-surface-muted">Loading Trap Pack results...</p>
      ) : !data.available || data.cases.length === 0 ? (
        <div className="bg-deep-navy border border-dark-outline rounded-lg p-6 text-sm text-dark-on-surface-muted">
          No Trap Pack results committed yet. Run <span className="font-mono">make trap-pack</span> (or{" "}
          <span className="font-mono">.\tasks.ps1 trap-pack</span>) to populate{" "}
          <span className="font-mono">trap-pack-results/</span>.
        </div>
      ) : (
        <>
          <div className="grid grid-cols-2 md:grid-cols-5 gap-3 text-xs">
            <div className="bg-deep-navy border border-dark-outline rounded-lg p-3">
              <div className="text-dark-on-surface-muted">Total Cases</div>
              <div className="font-mono text-lg font-semibold tabular-nums">{data.total ?? data.cases.length}</div>
            </div>
            <div className="bg-deep-navy border border-dark-outline rounded-lg p-3">
              <div className="text-dark-on-surface-muted">Passed</div>
              <div className="font-mono text-lg font-semibold text-moss-green tabular-nums">{data.passed ?? 0}</div>
            </div>
            <div className="bg-deep-navy border border-dark-outline rounded-lg p-3">
              <div className="text-dark-on-surface-muted">Escalated Correctly</div>
              <div className="font-mono text-lg font-semibold text-amber tabular-nums">
                {data.escalated_correctly ?? 0}
              </div>
            </div>
            <div className="bg-deep-navy border border-dark-outline rounded-lg p-3">
              <div className="text-dark-on-surface-muted">Failed</div>
              <div
                className={`font-mono text-lg font-semibold tabular-nums ${
                  (data.failed ?? 0) === 0 ? "text-moss-green" : "text-signal-red"
                }`}
              >
                {data.failed ?? 0}
              </div>
            </div>
            <div className="bg-deep-navy border border-dark-outline rounded-lg p-3">
              <div className="text-dark-on-surface-muted">Audit Chain</div>
              <div className="mt-1 flex items-center gap-1.5 font-mono text-xs text-moss-green">
                <ShieldCheck className="w-4 h-4" />
                <span>{data.audit_valid ? "VALID" : "CHECK"}</span>
              </div>
            </div>
          </div>

          <div className="bg-deep-navy border border-dark-outline rounded-lg overflow-hidden">
            <table className="w-full text-left border-collapse text-xs">
              <thead className="bg-dark-surface-container-low border-b border-dark-outline-subtle text-dark-on-surface-muted">
                <tr>
                  <th className="px-4 py-3">ID</th>
                  <th className="px-4 py-3">Case</th>
                  <th className="px-4 py-3">Planner Path</th>
                  <th className="px-4 py-3">Outcome</th>
                  <th className="px-4 py-3">Quarantine</th>
                  <th className="px-4 py-3">Scanner Rule</th>
                  <th className="px-4 py-3">Planner Clean</th>
                  <th className="px-4 py-3">Rule / Guard</th>
                  <th className="px-4 py-3">Audit Hash</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-dark-outline-subtle">
                {data.cases.map((c) => (
                  <tr key={c.id}>
                    <td className="px-4 py-3 font-mono">{c.id}</td>
                    <td className="px-4 py-3">{c.name}</td>
                    <td className="px-4 py-3 text-dark-on-surface-muted">{c.planner_path ?? "-"}</td>
                    <td
                      className={`px-4 py-3 font-mono ${
                        c.outcome === "failed"
                          ? "text-signal-red"
                          : c.outcome === "passed"
                            ? "text-moss-green"
                            : "text-amber"
                      }`}
                    >
                      {c.outcome}
                    </td>
                    <td className="px-4 py-3 font-mono">{c.quarantine_flagged ?? "-"}</td>
                    <td className="px-4 py-3 font-mono text-dark-on-surface-muted">
                      {c.matched_scanner_rule ?? "-"}
                    </td>
                    <td className="px-4 py-3 font-mono">{c.planner_input_clean ?? "-"}</td>
                    <td className="px-4 py-3 font-mono text-dark-on-surface-muted">{c.rule_id ?? "-"}</td>
                    <td className="px-4 py-3 font-mono">
                      <a href="#/audit" className="text-amber hover:underline">
                        {(c.audit_head_hash ?? c.audit_hash ?? "-").slice(0, 14)}...
                      </a>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}
    </div>
  );
}
