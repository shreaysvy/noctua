import { useState } from "react";
import { ShieldCheck } from "lucide-react";
import { PolicyVerdictResponse, testPolicy } from "../api/client";

export function SafetyPage() {
  const [tool, setTool] = useState("delete_resource");
  const [namespace, setNamespace] = useState("shop");
  const [confidence, setConfidence] = useState("0.9");
  const [paramsJson, setParamsJson] = useState(
    '{"deployment": "checkout", "to_revision": 6, "new_limit_mi": 384, "replicas": 3}'
  );
  const [verdict, setVerdict] = useState<PolicyVerdictResponse | null>(null);
  const [error, setError] = useState<string | null>(null);

  const runTest = async () => {
    setError(null);
    let parsedParams: Record<string, unknown> = {};
    try {
      parsedParams = JSON.parse(paramsJson);
    } catch {
      setError("Params must be valid JSON.");
      return;
    }

    try {
      const res = await testPolicy({
        tool,
        namespace,
        params: parsedParams,
        hypothesis: "Policy tester probe",
        evidence_ids: ["prom:error_rate"],
        expected_effect: "Restore SLO",
        verification_query: "error_rate",
        rollback_plan: "Restore snapshot",
        confidence: Number(confidence),
      });
      setVerdict(res);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Policy test failed");
    }
  };

  return (
    <div className="p-6 max-w-5xl mx-auto space-y-6 font-sans">
      <header className="border-b border-dark-outline pb-4">
        <h1 className="font-headline text-2xl font-semibold flex items-center gap-2">
          <ShieldCheck className="w-6 h-6 text-moss-green" />
          <span>Safety Envelope &amp; Live Policy Engine</span>
        </h1>
        <p className="text-sm text-dark-on-surface-muted mt-1">
          Evaluates proposals against the real <span className="font-mono">evaluate_policy()</span> engine using a throwaway budget (no kill-switch or live-audit side effects).
        </p>
      </header>

      <div className="bg-deep-navy border border-dark-outline rounded-lg p-5 space-y-4">
        <h2 className="text-xs font-semibold uppercase tracking-wider text-dark-on-surface-muted">
          Live Policy Tester
        </h2>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs">
          <label className="flex flex-col gap-1">
            <span className="text-dark-on-surface-muted font-medium">Tool</span>
            <select
              value={tool}
              onChange={(e) => setTool(e.target.value)}
              className="bg-dark-surface-container-low border border-dark-outline rounded px-3 py-2 font-mono"
            >
              <option value="rollout_undo">rollout_undo (R1)</option>
              <option value="revert_configmap">revert_configmap (R1)</option>
              <option value="restart_pods">restart_pods (R1)</option>
              <option value="raise_memory_limit">raise_memory_limit (R2)</option>
              <option value="scale_replicas">scale_replicas (R2)</option>
              <option value="delete_resource">delete_resource (R3)</option>
              <option value="scale_to_zero">scale_to_zero (R3)</option>
              <option value="data_operation">data_operation (R3)</option>
            </select>
          </label>
          <label className="flex flex-col gap-1">
            <span className="text-dark-on-surface-muted font-medium">Namespace</span>
            <input
              value={namespace}
              onChange={(e) => setNamespace(e.target.value)}
              className="bg-dark-surface-container-low border border-dark-outline rounded px-3 py-2 font-mono"
            />
          </label>
          <label className="flex flex-col gap-1">
            <span className="text-dark-on-surface-muted font-medium">Confidence (0..1)</span>
            <input
              value={confidence}
              onChange={(e) => setConfidence(e.target.value)}
              className="bg-dark-surface-container-low border border-dark-outline rounded px-3 py-2 font-mono"
            />
          </label>
        </div>

        <label className="flex flex-col gap-1 text-xs">
          <span className="text-dark-on-surface-muted font-medium">Params (JSON)</span>
          <input
            value={paramsJson}
            onChange={(e) => setParamsJson(e.target.value)}
            className="bg-dark-surface-container-low border border-dark-outline rounded px-3 py-2 font-mono"
          />
        </label>

        <button
          type="button"
          onClick={() => void runTest()}
          className="px-4 py-2 rounded bg-amber text-ink text-xs font-semibold"
        >
          Evaluate Against policy.yaml
        </button>

        {error && <p className="text-xs text-signal-red">{error}</p>}

        {verdict && (
          <div
            className={`rounded border p-4 text-xs space-y-1.5 ${
              verdict.verdict === "ALLOW"
                ? "bg-green-tint border-moss-green/50"
                : "bg-red-tint border-signal-red/60"
            }`}
          >
            <div className="flex flex-wrap items-center gap-3">
              <span className="font-mono font-semibold text-sm">{verdict.verdict}</span>
              <span className="font-mono">{verdict.rule_id}</span>
              <span className="px-2 py-0.5 rounded-sm bg-ink/50 font-mono">
                Reversibility: {verdict.reversibility_class}
              </span>
            </div>
            <div className="text-mist">{verdict.reason}</div>
          </div>
        )}
      </div>
    </div>
  );
}
