import { useCallback, useEffect, useState } from "react";
import { Download, ShieldAlert, ShieldCheck } from "lucide-react";
import {
  AuditVerifyResponse,
  exportAuditJsonl,
  fetchAuditVerify,
  fetchIncidents,
  KillInfo,
  runTamperDemo,
  TamperDemoResponse,
  testKillPaths,
  KillPathsTestResponse,
} from "../api/client";

export function AuditPage() {
  const [verify, setVerify] = useState<AuditVerifyResponse | null>(null);
  const [tamper, setTamper] = useState<TamperDemoResponse | null>(null);
  const [killInfo, setKillInfo] = useState<KillInfo | undefined>(undefined);
  const [killTest, setKillTest] = useState<KillPathsTestResponse | null>(null);
  const [mode, setMode] = useState<string>("SIM");
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      const [v, inc] = await Promise.all([fetchAuditVerify(), fetchIncidents()]);
      setVerify(v);
      setKillInfo(inc.kill_info);
      setMode(inc.mode);
      setError(null);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to verify audit log");
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const handleExportJsonl = async () => {
    const raw = await exportAuditJsonl();
    const blob = new Blob([raw], { type: "application/x-ndjson" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "noctua-audit.jsonl";
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="p-6 max-w-5xl mx-auto space-y-6 font-sans">
      <header className="border-b border-dark-outline pb-4 flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="font-headline text-2xl font-semibold">Audit Trail &amp; Kill Switch Center</h1>
          <p className="text-sm text-dark-on-surface-muted mt-1">
            Hash-chained JSONL verification (<span className="font-mono">SHA256(prev_hash + canonical_json(entry))</span>) and non-destructive tamper demo on a copy.
          </p>
        </div>
        <div className="flex gap-2">
          <button
            type="button"
            onClick={() => void handleExportJsonl()}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded bg-dark-surface-container-high border border-dark-outline text-xs font-semibold hover:border-amber"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Export JSONL</span>
          </button>
          <button
            type="button"
            onClick={() => void load()}
            className="px-4 py-2 rounded bg-dark-surface-container-high border border-dark-outline text-xs font-semibold hover:border-amber"
          >
            Re-verify Chain
          </button>
        </div>
      </header>

      {error && <div className="bg-red-tint border border-signal-red rounded p-3 text-xs">{error}</div>}

      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        <div className="bg-deep-navy border border-dark-outline rounded-lg p-5 space-y-3">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-dark-on-surface-muted">
            Audit Chain Status
          </h2>
          {verify ? (
            <div className="space-y-2 text-xs">
              <div className="flex items-center gap-2">
                {verify.count === 0 && verify.tampered_index === null ? (
                  <ShieldCheck className="w-5 h-5 text-dark-on-surface-muted" />
                ) : verify.valid ? (
                  <ShieldCheck className="w-5 h-5 text-moss-green" />
                ) : (
                  <ShieldAlert className="w-5 h-5 text-signal-red" />
                )}
                <span
                  className={`font-semibold ${
                    verify.count === 0 && verify.tampered_index === null
                      ? "text-dark-on-surface-muted"
                      : verify.valid
                        ? "text-moss-green"
                        : "text-signal-red"
                  }`}
                >
                  {verify.count === 0 && verify.tampered_index === null ? "No audit records yet" : verify.reason}
                </span>
              </div>
              <div className="font-mono text-dark-on-surface-muted break-words">
                head_hash: {verify.head_hash || "none"}
              </div>
            </div>
          ) : (
            <p className="text-xs text-dark-on-surface-muted">Loading...</p>
          )}
        </div>

        <div className="bg-deep-navy border border-dark-outline rounded-lg p-5 space-y-3">
          <div className="flex items-center justify-between">
            <h2 className="text-xs font-semibold uppercase tracking-wider text-dark-on-surface-muted">
              Tamper Demo (Runs on Copy)
            </h2>
            <button
              type="button"
              onClick={async () => setTamper(await runTamperDemo())}
              className="px-3 py-1.5 rounded bg-amber text-ink text-xs font-semibold"
            >
              Simulate Tamper
            </button>
          </div>
          {tamper ? (
            <div className="space-y-1 text-xs">
              {!tamper.ready ? (
                <p className="text-dark-on-surface-muted">{tamper.reason}</p>
              ) : (
                <>
                  <div className="text-moss-green font-medium">
                    Original log valid: <span className="font-mono">{String(tamper.original_valid)}</span>
                  </div>
                  <div className="text-signal-red font-medium">
                    Tampered copy valid: <span className="font-mono">{String(tamper.tampered_valid)}</span> (detected at index{" "}
                    <span className="font-mono">#{tamper.tampered_index}</span>)
                  </div>
                  <div className="font-mono text-dark-on-surface-muted">{tamper.reason}</div>
                </>
              )}
            </div>
          ) : (
            <p className="text-xs text-dark-on-surface-muted">
              Copies the JSONL log to a temporary file, mutates record #1, and verifies exact index detection without touching the active audit log.
            </p>
          )}
        </div>
      </div>

      <div className="bg-deep-navy border border-dark-outline rounded-lg p-5 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-dark-on-surface-muted">
            Kill Switch Paths &amp; Hard-Kill RBAC Revocation
          </h2>
          <button
            type="button"
            onClick={async () => {
              try {
                const res = await testKillPaths();
                setKillTest(res);
                await load();
              } catch (e) {
                setError(e instanceof Error ? e.message : "Failed to test kill paths");
              }
            }}
            className="px-3 py-1.5 rounded bg-amber text-ink text-xs font-semibold"
          >
            Test kill paths
          </button>
        </div>
        {killTest && (
          <div className="text-xs font-mono text-moss-green">
            Tested: button={killTest.paths.button} · stop_file={killTest.paths.stop_file} · cli={killTest.paths.cli}
          </div>
        )}
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
          <div className="bg-dark-surface-container-low border border-dark-outline-subtle rounded p-3 space-y-1">
            <div className="font-semibold">1. Dashboard Kill Button → POST /kill</div>
            <div className="text-dark-on-surface-muted font-mono">
              Last tested: {killInfo?.last_tested.button ?? "not tested this session"}
            </div>
          </div>
          <div className="bg-dark-surface-container-low border border-dark-outline-subtle rounded p-3 space-y-1">
            <div className="font-semibold">2. CLI Command → noctua stop</div>
            <div className="text-dark-on-surface-muted font-mono">
              Last tested: {killInfo?.last_tested.cli ?? "not tested this session"}
            </div>
          </div>
          <div className="bg-dark-surface-container-low border border-dark-outline-subtle rounded p-3 space-y-1">
            <div className="font-semibold">3. Disk Flag → STOP file (fail-closed)</div>
            <div className="text-dark-on-surface-muted font-mono">
              Last tested: {killInfo?.last_tested.stop_file ?? "not tested this session"}
            </div>
          </div>
          <div className="bg-dark-surface-container-low border border-dark-outline-subtle rounded p-3 space-y-1">
            <div className="font-semibold">Hard Kill: RoleBinding Revocation</div>
            <div className="text-amber font-mono">
              {mode === "SIM" || mode === "REPLAY" ? "simulated in SIM" : "LIVE RBAC revoke"}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
