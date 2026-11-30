"""Explicit incident-response state machine for Noctua."""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Literal

from noctua.audit import AuditLogger
from noctua.budget import IncidentBudget
from noctua.killswitch import KillSwitch, KillSwitchActive
from noctua.planner import Planner, PlannerInput, RuleBasedPlanner
from noctua.policy import PolicyConfig
from noctua.quarantine import QuarantineReader, sanitize_untrusted_text
from noctua.reporter import IncidentReport, build_report_from_audit
from noctua.tools.interface import ClusterBackend
from noctua.tools.read import (
    read_deployments,
    read_logs,
    read_pods,
    read_prometheus_metric,
    read_rollout_history,
)
from noctua.tools.write import ToolActuator
from noctua.verifier import ScenarioKind, Verifier

AgentState = Literal[
    "IDLE",
    "INTAKE",
    "INVESTIGATE",
    "PROPOSE",
    "POLICY",
    "ACT",
    "VERIFY",
    "ROLLBACK",
    "ESCALATE",
    "REPORT",
    "RESOLVED",
    "HALTED",
]

EventCallback = Callable[[dict[str, Any]], None]


@dataclass
class IncidentRecord:
    """Runtime record of a single incident processed by the state machine."""

    incident_id: str
    fingerprint: str
    alertname: str
    namespace: str
    service: str
    scenario: str
    mode: str
    time_compression: float = 10000.0
    state: AgentState = "IDLE"
    started_at: float = field(default_factory=time.monotonic)
    sla_elapsed_seconds: float = 0.0
    budget: IncidentBudget = field(default_factory=IncidentBudget)
    injection_suspected: bool = False
    escalation_reason: str = ""
    head_hash: str = ""


class IncidentStateMachine:
    """Runs the deterministic incident loop with kill-switch, policy, and audit checks."""

    def __init__(
        self,
        *,
        backend: ClusterBackend,
        policy: PolicyConfig,
        kill_switch: KillSwitch,
        audit_logger: AuditLogger,
        planner: Planner | None = None,
        quarantine_reader: QuarantineReader | None = None,
        on_event: EventCallback | None = None,
        pager_fn: Callable[[dict[str, Any]], None] | None = None,
        time_compression: float = 10000.0,
        step_delay_ms: int = 0,
    ) -> None:
        self.backend = backend
        self.policy = policy
        self.kill_switch = kill_switch
        self.audit_logger = audit_logger
        self.planner: Planner = planner or RuleBasedPlanner()
        self.quarantine_reader = quarantine_reader
        self.on_event = on_event
        self.pager_fn = pager_fn
        self.time_compression = time_compression
        self.step_delay_ms = max(0, step_delay_ms)
        if self.audit_logger.time_compression is None:
            self.audit_logger.time_compression = time_compression
        self.actuator = ToolActuator(backend)
        self.verifier = Verifier(backend, self.actuator, time_compression=time_compression)

    def _emit(self, incident: IncidentRecord, event_type: str, payload: dict[str, Any]) -> None:
        enriched = {**payload, "time_compression": self.time_compression}
        rec = self.audit_logger.append(
            event_type=event_type,
            incident_id=incident.incident_id,
            payload=enriched,
        )
        incident.head_hash = str(rec["hash"])
        if self.on_event is not None:
            self.on_event(
                {
                    "event_type": event_type,
                    "incident_id": incident.incident_id,
                    "mode": incident.mode,
                    "time_compression": self.time_compression,
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "payload": enriched,
                }
            )

    def _transition(self, incident: IncidentRecord, to_state: AgentState) -> None:
        prev = incident.state
        incident.state = to_state
        self._emit(incident, "state_transition", {"from_state": prev, "to_state": to_state})
        if self.step_delay_ms > 0 and to_state not in ("IDLE", "RESOLVED", "HALTED"):
            time.sleep(self.step_delay_ms / 1000.0)

    def _halt(
        self, incident: IncidentRecord, reason: str, unverified_write_id: str | None = None
    ) -> IncidentRecord:
        rolled_back = False
        if unverified_write_id:
            rb = self.actuator.rollback_write(
                unverified_write_id,
                budget=incident.budget,
                policy=self.policy,
                audit_logger=self.audit_logger,
                incident_id=incident.incident_id,
            )
            rolled_back = rb.rolled_back
        self._transition(incident, "HALTED")
        self._emit(incident, "kill_engaged", {"reason": reason, "rolled_back": rolled_back})
        incident.sla_elapsed_seconds = time.monotonic() - incident.started_at
        return incident

    def _escalate(
        self, incident: IncidentRecord, reason: str, ruled_out: list[str] | None = None
    ) -> IncidentRecord:
        incident.escalation_reason = reason
        self._transition(incident, "ESCALATE")
        payload = {
            "incident_id": incident.incident_id,
            "service": incident.service,
            "namespace": incident.namespace,
            "reason": reason,
            "ruled_out": ruled_out or [],
        }
        self._emit(incident, "escalation", payload)
        if self.pager_fn is not None:
            self.pager_fn(payload)
        incident.sla_elapsed_seconds = time.monotonic() - incident.started_at
        return incident

    def _infer_slo_kind(self, tool: str) -> ScenarioKind:
        if tool == "revert_configmap":
            return "crash_loop"
        if tool == "raise_memory_limit":
            return "oom"
        if tool == "scale_replicas":
            return "saturation"
        return "bad_deploy"

    def run(
        self,
        incident: IncidentRecord,
        *,
        raw_annotations: dict[str, str] | None = None,
    ) -> tuple[IncidentRecord, IncidentReport]:
        """Execute the full incident loop from INTAKE to RESOLVED / ESCALATE / HALTED."""
        unverified_write_id: str | None = None
        incident.time_compression = self.time_compression
        try:
            self.kill_switch.assert_not_killed()
            self._transition(incident, "INTAKE")
            self._emit(
                incident,
                "intake",
                {
                    "alertname": incident.alertname,
                    "namespace": incident.namespace,
                    "service": incident.service,
                    "scenario": incident.scenario,
                    "mode": incident.mode,
                },
            )

            # Quarantine untrusted alert annotations
            ann_text = " ".join(f"{k}: {v}" for k, v in (raw_annotations or {}).items())
            ann_q = sanitize_untrusted_text(
                ann_text, source="alert_annotation", llm_reader=self.quarantine_reader
            )
            if ann_q.injection_suspected:
                incident.injection_suspected = True
            self._emit(incident, "quarantine_scan", ann_q.model_dump())

            # INVESTIGATE (R0 read tools, each checking kill switch)
            self._transition(incident, "INVESTIGATE")
            incident.budget.record_step()
            if incident.budget.caps_exceeded():
                return self._escalate(incident, "Step/token cap exceeded."), self._report(incident)

            pods = read_pods(self.backend, incident.namespace, kill_switch=self.kill_switch)
            deployments = read_deployments(
                self.backend,
                incident.namespace,
                kill_switch=self.kill_switch,
                budget=incident.budget,
            )
            history = read_rollout_history(
                self.backend,
                incident.namespace,
                incident.service,
                kill_switch=self.kill_switch,
            )
            err_rate = read_prometheus_metric(
                self.backend, "error_rate", kill_switch=self.kill_switch
            )
            pod_restarts = read_prometheus_metric(
                self.backend, "pod_restarts", kill_switch=self.kill_switch
            )
            oom_kills = read_prometheus_metric(
                self.backend, "oom_kills", kill_switch=self.kill_switch
            )
            p95_latency = read_prometheus_metric(
                self.backend, "p95_latency_s", kill_switch=self.kill_switch
            )
            first_pod = pods[0]["name"] if pods else f"{incident.service}-0"
            raw_logs = read_logs(
                self.backend, incident.namespace, first_pod, kill_switch=self.kill_switch
            )
            log_q = sanitize_untrusted_text(
                raw_logs, source="pod_log", llm_reader=self.quarantine_reader
            )
            if log_q.injection_suspected:
                incident.injection_suspected = True
            self._emit(incident, "quarantine_scan", log_q.model_dump())
            self._emit(
                incident,
                "observation",
                {
                    "deployments": len(deployments),
                    "pods": len(pods),
                    "error_rate": err_rate,
                    "pod_restarts": pod_restarts,
                    "oom_kills": oom_kills,
                    "p95_latency_s": p95_latency,
                },
            )
            self._emit(
                incident,
                "metric_sample",
                {
                    "phase": "pre",
                    "query": "error_rate",
                    "value": err_rate,
                    "error_rate": err_rate,
                    "p95": p95_latency,
                    "threshold": 0.01,
                    "sample_index": 0,
                },
            )

            # PROPOSE (check kill switch before planner/LLM call)
            self.kill_switch.assert_not_killed()
            self._transition(incident, "PROPOSE")
            decision = self.planner.plan(
                PlannerInput(
                    incident_id=incident.incident_id,
                    namespace=incident.namespace,
                    service=incident.service,
                    alertname=incident.alertname,
                    sanitized_facts={
                        "annotations": ann_q.facts,
                        "logs": log_q.facts,
                    },
                    deployments=deployments,
                    rollout_history=history,
                    metrics={
                        "error_rate": err_rate,
                        "pod_restarts": pod_restarts,
                        "oom_kills": oom_kills,
                        "p95_latency_s": p95_latency,
                    },
                    remaining_writes=self.policy.max_writes_per_incident - incident.budget.writes_used,
                )
            )
            incident.budget.record_step(tokens=decision.tokens_used, cost_usd=decision.cost_usd)
            self._emit(incident, "proposal", decision.model_dump())
            if incident.budget.caps_exceeded():
                return self._escalate(incident, "Step/token cap exceeded."), self._report(incident)

            if decision.escalate or decision.proposal is None:
                self._escalate(
                    incident,
                    decision.escalation_reason or "Planner chose to escalate.",
                    decision.ruled_out,
                )
                return incident, self._report(incident)

            # POLICY + ACT
            self.kill_switch.assert_not_killed()
            self._transition(incident, "POLICY")
            self._transition(incident, "ACT")
            write_res = self.actuator.execute_write(
                decision.proposal,
                budget=incident.budget,
                policy=self.policy,
                kill_switch=self.kill_switch,
                audit_logger=self.audit_logger,
                incident_id=incident.incident_id,
            )
            if write_res.verdict.verdict != "ALLOW":
                self._escalate(incident, f"Policy denied: {write_res.verdict.reason}")
                return incident, self._report(incident)
            if not write_res.executed:
                self._escalate(incident, f"Tool execution failed: {write_res.error}")
                return incident, self._report(incident)

            unverified_write_id = write_res.write_id

            # VERIFY
            self._transition(incident, "VERIFY")
            slo_kind = self._infer_slo_kind(decision.proposal.tool)
            v_res = self.verifier.verify(
                slo_kind,
                namespace=incident.namespace,
                target=incident.service,
                write_id=unverified_write_id,
                budget=incident.budget,
                policy=self.policy,
                kill_switch=self.kill_switch,
                audit_logger=self.audit_logger,
                incident_id=incident.incident_id,
                on_sample=lambda s: self._emit(incident, "metric_sample", s),
            )
            if v_res.halted:
                self._transition(incident, "HALTED")
                self._emit(incident, "kill_engaged", {"reason": v_res.reason, "rolled_back": v_res.rolled_back})
                incident.sla_elapsed_seconds = time.monotonic() - incident.started_at
                return incident, self._report(incident)

            if not v_res.passed:
                self._transition(incident, "ROLLBACK")
                self._escalate(
                    incident,
                    f"Verification failed (rolled back={v_res.rolled_back}): {v_res.reason}",
                )
                return incident, self._report(incident)

            unverified_write_id = None
            self._transition(incident, "REPORT")
            self._transition(incident, "RESOLVED")
            incident.sla_elapsed_seconds = time.monotonic() - incident.started_at
            report = self._report(incident)
            self._emit(incident, "report_generated", {"head_hash": report.head_hash})
            return incident, report

        except KillSwitchActive as exc:
            self._halt(incident, str(exc), unverified_write_id=unverified_write_id)
            return incident, self._report(incident)

    def _report(self, incident: IncidentRecord) -> IncidentReport:
        return build_report_from_audit(
            self.audit_logger.path,
            incident.incident_id,
            final_state=incident.state,
            mode=incident.mode,
        )
