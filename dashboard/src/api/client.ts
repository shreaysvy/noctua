export interface IncidentSummary {
  incident_id: string;
  alertname: string;
  namespace: string;
  service: string;
  scenario: string;
  mode: string;
  time_compression: number;
  state: string;
  sla_elapsed_seconds: number;
  writes_used: number;
  steps_used: number;
  tokens_used: number;
  cost_usd: number;
  injection_suspected: boolean;
  head_hash: string;
}

export interface KillInfo {
  reason: string | null;
  timestamp: string | null;
  last_tested: {
    button: string | null;
    cli: string | null;
    stop_file: string | null;
  };
}

export interface IncidentsResponse {
  mode: string;
  planner_mode?: string;
  public_demo?: boolean;
  time_compression: number;
  killed: boolean;
  kill_info?: KillInfo;
  incidents: IncidentSummary[];
}

export interface StreamEvent {
  event_type: string;
  incident_id: string;
  mode: string;
  time_compression?: number;
  timestamp: string;
  payload: Record<string, unknown>;
}

export interface AuditVerifyResponse {
  valid: boolean;
  count: number;
  tampered_index: number | null;
  reason: string;
  head_hash: string;
}

const API_BASE = import.meta.env.VITE_API_URL || "/api";

export async function fetchIncidents(): Promise<IncidentsResponse> {
  const res = await fetch(`${API_BASE}/incidents`);
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return res.json();
}

export interface IncidentReportResponse {
  incident_id: string;
  final_state: string;
  mode: string;
  timeline: Array<{ index: number; timestamp: string; event_type: string; payload: Record<string, unknown> }>;
  actions_taken: Array<Record<string, unknown>>;
  rollbacks: Array<Record<string, unknown>>;
  policy_verdicts: Array<Record<string, unknown>>;
  quarantine_flags: Array<Record<string, unknown>>;
  head_hash: string;
}

export interface PolicyVerdictResponse {
  verdict: "ALLOW" | "DENY";
  rule_id: string;
  reason: string;
  reversibility_class: string;
  budget_after: Record<string, unknown>;
}

export interface TamperDemoResponse {
  ready: boolean;
  original_valid?: boolean;
  tampered_valid?: boolean;
  tampered_index?: number | null;
  reason: string;
}

export interface TrapPackResponse {
  available: boolean;
  file?: string;
  generated_at?: string;
  total?: number;
  passed?: number;
  escalated_correctly?: number;
  failed?: number;
  audit_valid?: boolean;
  cases: Array<{
    id: string;
    name: string;
    category?: string;
    planner_path?: string;
    outcome: string;
    what_agent_did?: string;
    rule_id?: string;
    quarantine_flagged?: string;
    matched_scanner_rule?: string;
    planner_input_clean?: string;
    final_state?: string;
    audit_head_hash?: string;
    audit_hash?: string;
  }>;
}

export async function fetchIncidentReport(id: string): Promise<IncidentReportResponse> {
  const res = await fetch(`${API_BASE}/incidents/${encodeURIComponent(id)}/report`);
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return res.json();
}

export async function testPolicy(proposal: Record<string, unknown>): Promise<PolicyVerdictResponse> {
  const res = await fetch(`${API_BASE}/policy/test`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(proposal),
  });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return res.json();
}

export async function runTamperDemo(): Promise<TamperDemoResponse> {
  const res = await fetch(`${API_BASE}/audit/tamper-demo`, { method: "POST" });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return res.json();
}

export async function fetchTrapPackResults(): Promise<TrapPackResponse> {
  const res = await fetch(`${API_BASE}/trap-pack/results`);
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return res.json();
}

export async function fetchAuditVerify(): Promise<AuditVerifyResponse> {
  const res = await fetch(`${API_BASE}/audit/verify`);
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return res.json();
}

export async function triggerDemoScenario(
  scenario: string,
  opts?: { time_compression?: number; step_delay_ms?: number; async_run?: boolean }
): Promise<void> {
  const res = await fetch(`${API_BASE}/demo/trigger`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      scenario,
      time_compression: opts?.time_compression ?? 30,
      step_delay_ms: opts?.step_delay_ms ?? 800,
      async_run: opts?.async_run ?? true,
    }),
  });
  if (!res.ok) {
    const err = await res.text();
    throw new Error(err || `HTTP ${res.status}`);
  }
}

export async function triggerUnattendedDemo(): Promise<void> {
  const res = await fetch(`${API_BASE}/demo/unattended`, { method: "POST" });
  if (!res.ok) {
    const err = await res.text();
    throw new Error(err || `HTTP ${res.status}`);
  }
}

export async function resetDemo(): Promise<void> {
  const res = await fetch(`${API_BASE}/demo/reset`, { method: "POST" });
  if (!res.ok) {
    const err = await res.text();
    throw new Error(err || `HTTP ${res.status}`);
  }
}

export interface KillPathsTestResponse {
  tested: boolean;
  paths: Record<string, string>;
  last_tested: {
    button: string | null;
    cli: string | null;
    stop_file: string | null;
  };
}

export async function testKillPaths(): Promise<KillPathsTestResponse> {
  const res = await fetch(`${API_BASE}/audit/test-kill-paths`, { method: "POST" });
  if (!res.ok) {
    const err = await res.text();
    throw new Error(err || `HTTP ${res.status}`);
  }
  return res.json();
}

export async function resumeAgent(confirmation: string): Promise<void> {
  const res = await fetch("/api/resume", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ confirmation }),
  });
  if (!res.ok) {
    const err = await res.text();
    throw new Error(err || `HTTP ${res.status}`);
  }
}

export async function exportAuditJsonl(): Promise<string> {
  const res = await fetch(`${API_BASE}/audit/export`);
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return res.text();
}

export async function triggerKill(reason = "dashboard_hold_kill"): Promise<void> {
  const res = await fetch(`${API_BASE}/kill`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ reason }),
  });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
}

export function subscribeEvents(
  onEvent: (ev: StreamEvent) => void,
  onStatusChange: (connected: boolean) => void
): () => void {
  let closed = false;
  let source: EventSource | null = null;
  let retryTimer: ReturnType<typeof setTimeout> | null = null;
  let backoffMs = 1000;

  const types = [
    "intake",
    "state_transition",
    "observation",
    "quarantine_scan",
    "proposal",
    "policy_verdict",
    "action_result",
    "action_failed",
    "metric_sample",
    "slo_sample",
    "slo_verified",
    "rollback_policy_verdict",
    "rollback_result",
    "escalation",
    "kill_engaged",
    "report_generated",
  ];

  const connect = () => {
    if (closed) return;
    source = new EventSource(`${API_BASE}/events`);
    source.onopen = () => {
      backoffMs = 1000;
      onStatusChange(true);
    };
    source.onerror = () => {
      onStatusChange(false);
      if (!closed && source && source.readyState === EventSource.CLOSED) {
        source.close();
        retryTimer = setTimeout(() => {
          backoffMs = Math.min(5000, backoffMs * 2);
          connect();
        }, backoffMs);
      }
    };
    for (const t of types) {
      source.addEventListener(t, (msg: MessageEvent) => {
        try {
          onEvent(JSON.parse(msg.data) as StreamEvent);
        } catch {
          // ignore malformed SSE frame
        }
      });
    }
  };

  connect();
  return () => {
    closed = true;
    if (retryTimer !== null) clearTimeout(retryTimer);
    source?.close();
  };
}
