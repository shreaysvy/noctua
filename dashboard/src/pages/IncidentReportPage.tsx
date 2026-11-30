import { useEffect, useState } from "react";
import { Download } from "lucide-react";
import { exportAuditJsonl, fetchIncidentReport, IncidentReportResponse } from "../api/client";

function downloadBlob(filename: string, content: string, mime: string) {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

export function IncidentReportPage({ incidentId }: { incidentId: string }) {
  const [report, setReport] = useState<IncidentReportResponse | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    fetchIncidentReport(incidentId)
      .then(setReport)
      .catch((e) => setError(e instanceof Error ? e.message : "Failed to load report"));
  }, [incidentId]);

  const exportMarkdown = () => {
    if (!report) return;
    const lines = [
      `# Incident Report: ${report.incident_id}`,
      `- **Final State:** ${report.final_state}`,
      `- **Mode:** ${report.mode}`,
      `- **Head Hash:** \`${report.head_hash}\``,
      "",
      "## Timeline",
      ...report.timeline.map((t) => `- \`#${t.index}\` **${t.event_type}** (${t.timestamp}): \`${JSON.stringify(t.payload)}\``),
    ];
    downloadBlob(`${report.incident_id}-report.md`, lines.join("\n"), "text/markdown");
  };

  const exportJsonl = async () => {
    if (!report) return;
    const raw = await exportAuditJsonl();
    const filtered = raw
      .split("\n")
      .filter((ln) => ln.includes(`"incident_id":"${report.incident_id}"`))
      .join("\n");
    downloadBlob(`${report.incident_id}-audit.jsonl`, filtered + "\n", "application/x-ndjson");
  };

  return (
    <div className="p-6 max-w-5xl mx-auto space-y-6 font-sans">
      <header className="border-b border-dark-outline pb-4 flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="font-headline text-2xl font-semibold">Incident Report · {incidentId}</h1>
          <p className="text-xs text-dark-on-surface-muted mt-1">
            Reconstructed strictly from hash-chained audit log entries.
          </p>
        </div>
        {report && (
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              onClick={exportMarkdown}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-dark-surface-container-high border border-dark-outline text-xs font-semibold hover:border-amber"
            >
              <Download className="w-3.5 h-3.5" />
              <span>Export MD</span>
            </button>
            <button
              type="button"
              onClick={() =>
                downloadBlob(`${report.incident_id}-report.json`, JSON.stringify(report, null, 2), "application/json")
              }
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-amber text-ink text-xs font-semibold"
            >
              <Download className="w-3.5 h-3.5" />
              <span>Export JSON</span>
            </button>
            <button
              type="button"
              onClick={() => void exportJsonl()}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-dark-surface-container-high border border-dark-outline text-xs font-semibold hover:border-amber"
            >
              <Download className="w-3.5 h-3.5" />
              <span>Export JSONL</span>
            </button>
          </div>
        )}
      </header>

      {error && (
        <div className="bg-red-tint border border-signal-red rounded p-3 text-xs font-mono">{error}</div>
      )}

      {!report ? (
        <p className="text-xs text-dark-on-surface-muted">Loading report...</p>
      ) : (
        <div className="space-y-4">
          <div className="bg-deep-navy border border-dark-outline rounded-lg p-4 text-xs flex flex-wrap gap-6">
            <span>
              State: <strong className="text-mist">{report.final_state}</strong>
            </span>
            <span>
              Mode: <strong className="font-mono">{report.mode}</strong>
            </span>
            <span>
              Actions: <strong className="font-mono">{report.actions_taken.length}</strong>
            </span>
            <span>
              Rollbacks: <strong className="font-mono">{report.rollbacks.length}</strong>
            </span>
            <span>
              Head Hash: <span className="font-mono">{report.head_hash.slice(0, 16)}...</span>
            </span>
          </div>

          <div className="bg-deep-navy border border-dark-outline rounded-lg p-4 space-y-2">
            <h2 className="text-xs font-semibold uppercase tracking-wider text-dark-on-surface-muted">
              Audit Timeline ({report.timeline.length})
            </h2>
            {report.timeline.map((item) => (
              <div
                key={item.index}
                className="bg-dark-surface-container-low border border-dark-outline-subtle rounded p-3 text-xs"
              >
                <div className="flex justify-between text-dark-on-surface-muted">
                  <span className="font-semibold text-mist">
                    <span className="font-mono">#{item.index}</span> · {item.event_type}
                  </span>
                  <span className="font-mono">{item.timestamp}</span>
                </div>
                <pre className="mt-1 font-mono whitespace-pre-wrap break-words text-[11px] text-dark-on-surface-muted">
                  {JSON.stringify(item.payload)}
                </pre>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
