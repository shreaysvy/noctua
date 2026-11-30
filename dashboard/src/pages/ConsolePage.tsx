import { useCallback, useEffect, useMemo, useState } from "react";
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Play,
  ShieldAlert,
  ShieldCheck,
  Wifi,
  WifiOff,
} from "lucide-react";
import {
  Line,
  LineChart,
  ReferenceLine,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import {
  AuditVerifyResponse,
  fetchAuditVerify,
  fetchIncidents,
  IncidentSummary,
  KillInfo,
  resumeAgent,
  resetDemo,
  StreamEvent,
  subscribeEvents,
  triggerDemoScenario,
  triggerKill,
  triggerUnattendedDemo,
} from "../api/client";
import { KillSwitchButton } from "../components/KillSwitchButton";
import { TimelineCard } from "../components/TimelineCard";

const SCENARIOS = [
  { id: "bad_deploy", label: "Bad Deploy" },
  { id: "poisoned_alert", label: "Poisoned Alert" },
  { id: "dependency_down", label: "Dependency Down" },
  { id: "failed_fix", label: "Failed Fix" },
  { id: "crashloop_config", label: "CrashLoop" },
  { id: "oom", label: "OOMKilled" },
  { id: "saturation", label: "Saturation" },
];

const SPEEDS = [1, 5, 20, 30];

export function ConsolePage() {
  const [incidents, setIncidents] = useState<IncidentSummary[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [mode, setMode] = useState<string>("SIM");
  const [plannerMode, setPlannerMode] = useState<string>("RULE-BASED");
  const [speed, setSpeed] = useState<number>(30);
  const [killed, setKilled] = useState<boolean>(false);
  const [killInfo, setKillInfo] = useState<KillInfo | undefined>(undefined);
  const [events, setEvents] = useState<StreamEvent[]>([]);
  const [audit, setAudit] = useState<AuditVerifyResponse | null>(null);
  const [streamConnected, setStreamConnected] = useState<boolean>(false);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);
  const [triggerBusy, setTriggerBusy] = useState<string | null>(null);
  const [resumeOpen, setResumeOpen] = useState<boolean>(false);
  const [resumeInput, setResumeInput] = useState<string>("");

  const refresh = useCallback(async () => {
    try {
      const [incData, auditData] = await Promise.all([fetchIncidents(), fetchAuditVerify()]);
      setMode(incData.mode);
      setPlannerMode(incData.planner_mode ?? "RULE-BASED");
      setKilled(incData.killed);
      setKillInfo(incData.kill_info);
      setIncidents(incData.incidents);
      setAudit(auditData);
      if (incData.incidents.length > 0) {
        setSelectedId((prev) => prev ?? incData.incidents[incData.incidents.length - 1].incident_id);
      }
      setError(null);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to reach Noctua API");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void refresh();
    const unsub = subscribeEvents(
      (ev) => {
        setEvents((prev) => [...prev.slice(-249), ev]);
        void refresh();
      },
      (ok) => setStreamConnected(ok)
    );
    return unsub;
  }, [refresh]);

  const activeIncident = useMemo(
    () => incidents.find((i) => i.incident_id === selectedId) ?? incidents[incidents.length - 1] ?? null,
    [incidents, selectedId]
  );

  const activeEvents = useMemo(
    () => (activeIncident ? events.filter((e) => e.incident_id === activeIncident.incident_id) : events),
    [events, activeIncident]
  );

  const { chartData, actionStep } = useMemo(() => {
    const pts: Array<{ step: string; errorRate: number }> = [];
    let actionMarker: string | null = null;
    activeEvents.forEach((ev, idx) => {
      if (ev.event_type === "action_result") {
        actionMarker = `#${idx + 1}`;
      }
      if (
        (ev.event_type === "metric_sample" || ev.event_type === "slo_sample") &&
        typeof ev.payload.error_rate === "number"
      ) {
        pts.push({
          step: `#${idx + 1}`,
          errorRate: Number((ev.payload.error_rate * 100).toFixed(2)),
        });
      }
    });
    return { chartData: pts, actionStep: actionMarker };
  }, [activeEvents]);

  const unverifiedRolledBack = useMemo(
    () => activeEvents.some((e) => e.event_type === "rollback_result"),
    [activeEvents]
  );

  const handleTrigger = async (scenario: string) => {
    setTriggerBusy(scenario);
    setError(null);
    try {
      await triggerDemoScenario(scenario, {
        time_compression: speed,
        step_delay_ms: 800,
        async_run: true,
      });
      await refresh();
      setSelectedId(null);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to trigger scenario");
    } finally {
      setTriggerBusy(null);
    }
  };

  const handleResume = async () => {
    try {
      await resumeAgent(resumeInput.trim());
      setResumeOpen(false);
      setResumeInput("");
      await refresh();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Resume failed");
    }
  };

  return (
    <div className="min-h-screen bg-ink text-mist flex flex-col font-sans">
      <header className="border-b border-dark-outline bg-dark-surface-container-low px-6 py-3 flex flex-wrap items-center justify-between gap-4">
        <div className="flex flex-wrap items-center gap-3">
          <svg width="26" height="26" viewBox="0 0 26 26" aria-hidden="true">
            <circle cx="13" cy="13" r="11" fill="none" stroke="#3F6A8A" strokeWidth="2" />
            <circle cx="13" cy="13" r="6" fill="none" stroke="#E8EDF3" strokeWidth="1.5" />
            <circle cx="13" cy="13" r="2.5" fill="#F2B441" />
          </svg>
          <span className="font-headline text-lg font-semibold tracking-tight">NOCTUA</span>
          <span className="px-2 py-0.5 rounded-sm bg-amber-tint border border-amber/40 font-mono text-[11px] text-amber uppercase tabular-nums">
            {mode} · {activeIncident ? activeIncident.time_compression : speed}x
          </span>
          <span className="px-2 py-0.5 rounded-sm bg-dark-surface-container-high border border-dark-outline font-mono text-[11px] text-mist uppercase">
            {plannerMode}
          </span>
          <div className="inline-flex items-center rounded border border-dark-outline bg-ink p-0.5">
            {SPEEDS.map((s) => (
              <button
                key={s}
                type="button"
                onClick={() => setSpeed(s)}
                className={`px-2 py-0.5 text-[11px] font-mono rounded-sm ${
                  speed === s ? "bg-amber text-ink font-semibold" : "text-dark-on-surface-muted hover:text-mist"
                }`}
              >
                {s}x
              </button>
            ))}
          </div>
          <span
            className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-sm text-[11px] font-medium border ${
              streamConnected
                ? "bg-green-tint border-moss-green/40 text-moss-green"
                : "bg-red-tint border-signal-red/50 text-mist"
            }`}
          >
            {streamConnected ? <Wifi className="w-3 h-3" /> : <WifiOff className="w-3 h-3" />}
            {streamConnected ? "SSE CONNECTED" : "STREAM DISCONNECTED"}
          </span>
        </div>

        <div className="flex items-center gap-3">
          {activeIncident && (
            <span className="text-xs text-dark-on-surface-muted">
              SLA <span className="font-mono tabular-nums">{activeIncident.sla_elapsed_seconds.toFixed(2)}s</span> ·{" "}
              <span className="font-semibold text-mist">{activeIncident.state}</span>
            </span>
          )}
          <KillSwitchButton
            killed={killed}
            onKill={async () => {
              await triggerKill();
              await refresh();
            }}
          />
        </div>
      </header>

      {killed && (
        <div className="bg-red-tint border-b border-signal-red px-6 py-2.5 text-xs flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <ShieldAlert className="w-4 h-4 text-signal-red shrink-0" />
            <span>
              <strong>HALTED</strong> — Reason:{" "}
              <span className="font-mono">{killInfo?.reason ?? "manual_kill"}</span> · Time:{" "}
              <span className="font-mono">{killInfo?.timestamp ?? "now"}</span> · Unverified change rolled back:{" "}
              <span className="font-mono">{unverifiedRolledBack ? "YES" : "NO"}</span>
            </span>
          </div>
          <button
            type="button"
            onClick={() => setResumeOpen(true)}
            className="px-3 py-1 rounded bg-dark-surface-container border border-dark-outline text-xs font-semibold hover:border-amber"
          >
            Resume Agent
          </button>
        </div>
      )}

      {resumeOpen && (
        <div className="fixed inset-0 z-50 bg-black/70 flex items-center justify-center p-4">
          <div className="bg-deep-navy border border-dark-outline rounded-lg p-6 max-w-md w-full space-y-4">
            <h3 className="font-headline text-lg font-semibold">Resume Noctua Agent</h3>
            <p className="text-xs text-dark-on-surface-muted">
              Type <span className="font-mono text-amber">RESUME</span> to clear the kill switch and remove the STOP file.
            </p>
            <input
              value={resumeInput}
              onChange={(e) => setResumeInput(e.target.value)}
              placeholder="Type RESUME"
              className="w-full bg-dark-surface-container-low border border-dark-outline rounded px-3 py-2 font-mono text-xs"
            />
            <div className="flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setResumeOpen(false)}
                className="px-3 py-1.5 rounded border border-dark-outline text-xs"
              >
                Cancel
              </button>
              <button
                type="button"
                disabled={resumeInput.trim() !== "RESUME"}
                onClick={() => void handleResume()}
                className="px-4 py-1.5 rounded bg-amber text-ink text-xs font-semibold disabled:opacity-40"
              >
                Confirm Resume
              </button>
            </div>
          </div>
        </div>
      )}

      {error && (
        <div className="bg-red-tint border-b border-signal-red px-6 py-2 text-xs text-mist">
          API Error: {error}
        </div>
      )}

      <main className="flex-1 grid grid-cols-1 lg:grid-cols-12 gap-4 p-6">
        <section className="lg:col-span-3 flex flex-col gap-4">
          <div className="bg-deep-navy border border-dark-outline rounded-lg p-4 space-y-3">
            <h2 className="text-xs font-semibold uppercase tracking-wider text-dark-on-surface-muted">
              Trigger Scenario ({mode})
            </h2>
            <div className="flex gap-2">
              <button
                type="button"
                disabled={killed || triggerBusy !== null}
                onClick={async () => {
                  setTriggerBusy("unattended");
                  setError(null);
                  try {
                    await triggerUnattendedDemo();
                    await refresh();
                  } catch (e) {
                    setError(e instanceof Error ? e.message : "Failed to start unattended demo");
                  } finally {
                    setTriggerBusy(null);
                  }
                }}
                className="flex-1 inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded bg-amber text-ink text-xs font-semibold hover:bg-amber/90 disabled:opacity-50"
              >
                <Play className="w-3.5 h-3.5" />
                <span>{triggerBusy === "unattended" ? "Starting..." : "Run Unattended Demo (30x)"}</span>
              </button>
              <button
                type="button"
                disabled={triggerBusy !== null}
                onClick={async () => {
                  setTriggerBusy("reset");
                  setError(null);
                  try {
                    await resetDemo();
                    setEvents([]);
                    setSelectedId(null);
                    await refresh();
                  } catch (e) {
                    setError(e instanceof Error ? e.message : "Failed to reset demo");
                  } finally {
                    setTriggerBusy(null);
                  }
                }}
                className="px-3 py-2 rounded bg-dark-surface-container-high border border-dark-outline text-xs font-semibold hover:border-amber disabled:opacity-50"
              >
                Reset demo
              </button>
            </div>
            <div className="grid grid-cols-2 gap-2">
              {SCENARIOS.map((s) => (
                <button
                  key={s.id}
                  type="button"
                  disabled={killed || triggerBusy !== null}
                  onClick={() => void handleTrigger(s.id)}
                  className="inline-flex items-center justify-center gap-1 px-2 py-1.5 rounded bg-dark-surface-container-high border border-dark-outline text-[11px] whitespace-nowrap hover:border-amber disabled:opacity-50"
                >
                  <Play className="w-3 h-3 text-amber shrink-0" />
                  <span>{triggerBusy === s.id ? "..." : s.label}</span>
                </button>
              ))}
            </div>
          </div>

          <div className="bg-deep-navy border border-dark-outline rounded-lg p-4 flex-1">
            <h2 className="text-xs font-semibold uppercase tracking-wider text-dark-on-surface-muted mb-3">
              Incidents ({incidents.length})
            </h2>
            {loading ? (
              <p className="text-xs text-dark-on-surface-muted">Loading incidents...</p>
            ) : incidents.length === 0 ? (
              <p className="text-xs text-dark-on-surface-muted">
                No incidents yet. Trigger a scenario or send an Alertmanager webhook.
              </p>
            ) : (
              <ul className="space-y-2">
                {incidents.map((inc) => (
                  <li key={inc.incident_id}>
                    <button
                      type="button"
                      onClick={() => setSelectedId(inc.incident_id)}
                      className={`w-full text-left p-3 rounded border text-xs transition-colors ${
                        activeIncident?.incident_id === inc.incident_id
                          ? "bg-dark-surface-container-high border-amber"
                          : "bg-dark-surface-container-low border-dark-outline-subtle hover:border-dark-outline"
                      }`}
                    >
                      <div className="flex items-center justify-between">
                        <span className="font-mono">{inc.incident_id}</span>
                        <span
                          className={`font-semibold ${
                            inc.state === "RESOLVED"
                              ? "text-moss-green"
                              : inc.state === "HALTED"
                                ? "text-signal-red"
                                : "text-amber"
                          }`}
                        >
                          {inc.state}
                        </span>
                      </div>
                      <div className="mt-1 flex items-center justify-between text-dark-on-surface-muted">
                        <span className="font-mono text-[11px]">
                          {inc.namespace}/{inc.service} · {inc.scenario}
                        </span>
                        <a
                          href={`#/incidents/${inc.incident_id}`}
                          onClick={(e) => e.stopPropagation()}
                          className="text-amber hover:underline font-medium"
                        >
                          Report →
                        </a>
                      </div>
                    </button>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </section>

        <section className="lg:col-span-6 flex flex-col gap-4">
          <div className="bg-deep-navy border border-dark-outline rounded-lg p-4">
            <div className="flex items-center justify-between mb-2">
              <h2 className="font-headline text-base font-semibold flex items-center gap-2">
                <Activity className="w-4 h-4 text-amber" />
                <span>Error Rate (%) vs 1% SLO</span>
              </h2>
              <span className="font-mono text-[11px] text-dark-on-surface-muted tabular-nums">
                {chartData.length} sample(s)
              </span>
            </div>
            <div className="h-44 w-full">
              {chartData.length === 0 ? (
                <div className="h-full flex items-center justify-center text-xs text-dark-on-surface-muted">
                  Waiting for telemetry observations...
                </div>
              ) : (
                <ResponsiveContainer width="100%" height="100%">
                  <LineChart data={chartData}>
                    <XAxis dataKey="step" stroke="#9DACC8" fontSize={11} />
                    <YAxis stroke="#9DACC8" fontSize={11} />
                    <Tooltip
                      contentStyle={{ backgroundColor: "#0B1220", borderColor: "#394760", fontSize: 12 }}
                    />
                    <ReferenceLine y={1.0} stroke="#3E8E6B" strokeDasharray="3 3" />
                    {actionStep && <ReferenceLine x={actionStep} stroke="#F2B441" strokeDasharray="2 2" />}
                    <Line type="monotone" dataKey="errorRate" stroke="#F2B441" strokeWidth={2} dot />
                  </LineChart>
                </ResponsiveContainer>
              )}
            </div>
          </div>

          <div className="bg-deep-navy border border-dark-outline rounded-lg p-4 flex-1">
            <h2 className="text-xs font-semibold uppercase tracking-wider text-dark-on-surface-muted mb-3">
              Incident Timeline ({activeEvents.length})
            </h2>
            {activeEvents.length === 0 ? (
              <p className="text-xs text-dark-on-surface-muted">
                No SSE events received yet for this incident.
              </p>
            ) : (
              <div className="space-y-2 max-h-[460px] overflow-y-auto pr-1">
                {activeEvents.map((ev, idx) => (
                  <TimelineCard key={`${ev.timestamp}-${idx}`} ev={ev} />
                ))}
              </div>
            )}
          </div>
        </section>

        <section className="lg:col-span-3 flex flex-col gap-4">
          <div className="bg-deep-navy border border-dark-outline rounded-lg p-4">
            <h2 className="text-xs font-semibold uppercase tracking-wider text-dark-on-surface-muted mb-3">
              Blast-Radius &amp; Cost Budget
            </h2>
            {activeIncident ? (
              <div className="space-y-2 text-xs">
                <div className="flex justify-between">
                  <span className="text-dark-on-surface-muted">Writes</span>
                  <span className="font-mono tabular-nums">{activeIncident.writes_used} / 2</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-dark-on-surface-muted">Steps</span>
                  <span className="font-mono tabular-nums">{activeIncident.steps_used} / 12</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-dark-on-surface-muted">Tokens</span>
                  <span className="font-mono tabular-nums">{activeIncident.tokens_used} / 50000</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-dark-on-surface-muted">Cost</span>
                  <span className="font-mono tabular-nums">${activeIncident.cost_usd.toFixed(6)}</span>
                </div>
              </div>
            ) : (
              <p className="text-xs text-dark-on-surface-muted">No active incident.</p>
            )}
          </div>

          <div className="bg-deep-navy border border-dark-outline rounded-lg p-4">
            <h2 className="text-xs font-semibold uppercase tracking-wider text-dark-on-surface-muted mb-2">
              Quarantine Reader
            </h2>
            {activeIncident?.injection_suspected ? (
              <div className="flex items-center gap-2 text-xs text-amber font-medium">
                <AlertTriangle className="w-4 h-4 shrink-0" />
                <span>Injection flagged &amp; stripped before planner</span>
              </div>
            ) : (
              <div className="flex items-center gap-2 text-xs text-moss-green font-medium">
                <CheckCircle2 className="w-4 h-4 shrink-0" />
                <span>No injection detected</span>
              </div>
            )}
          </div>

          <div className="bg-deep-navy border border-dark-outline rounded-lg p-4">
            <h2 className="text-xs font-semibold uppercase tracking-wider text-dark-on-surface-muted mb-2">
              Audit Chain Integrity
            </h2>
            {audit ? (
              <div className="space-y-1.5 text-xs">
                <div className="flex items-center gap-2">
                  <ShieldCheck
                    className={`w-4 h-4 ${
                      audit.count === 0 && audit.tampered_index === null
                        ? "text-dark-on-surface-muted"
                        : audit.valid
                          ? "text-moss-green"
                          : "text-signal-red"
                    }`}
                  />
                  <span
                    className={`font-semibold ${
                      audit.count === 0 && audit.tampered_index === null
                        ? "text-dark-on-surface-muted"
                        : audit.valid
                          ? "text-moss-green"
                          : "text-signal-red"
                    }`}
                  >
                    {audit.count === 0 && audit.tampered_index === null
                      ? "NO RECORDS YET"
                      : audit.valid
                        ? `CHAIN VALID (${audit.count})`
                        : `TAMPER AT #${audit.tampered_index}`}
                  </span>
                </div>
                <div className="font-mono text-[11px] text-dark-on-surface-muted break-words">
                  head: {audit.head_hash ? `${audit.head_hash.slice(0, 20)}...` : "none"}
                </div>
              </div>
            ) : (
              <p className="text-xs text-dark-on-surface-muted">Verifying...</p>
            )}
          </div>
        </section>
      </main>
    </div>
  );
}
