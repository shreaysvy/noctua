"""SLO hold-window verifier with metric sanity checks and automatic rollback."""

from __future__ import annotations

import math
import time
from dataclasses import dataclass
from typing import Any, Literal

from noctua.audit import AuditLogger
from noctua.budget import IncidentBudget
from noctua.killswitch import KillSwitch, KillSwitchActive
from noctua.policy import PolicyConfig
from noctua.tools.interface import ClusterBackend
from noctua.tools.write import ToolActuator

ScenarioKind = Literal["bad_deploy", "crash_loop", "oom", "saturation"]


@dataclass(frozen=True)
class SLOSpec:
    """Verification threshold and hold window for an incident class."""

    kind: ScenarioKind
    hold_window_seconds: float
    query: str
    max_threshold: float | None = None


SLO_SPECS: dict[ScenarioKind, SLOSpec] = {
    "bad_deploy": SLOSpec(
        kind="bad_deploy",
        hold_window_seconds=180.0,
        query="error_rate",
        max_threshold=0.01,
    ),
    "crash_loop": SLOSpec(
        kind="crash_loop",
        hold_window_seconds=180.0,
        query="pod_restarts",
        max_threshold=0.0,
    ),
    "oom": SLOSpec(
        kind="oom",
        hold_window_seconds=300.0,
        query="oom_kills",
        max_threshold=0.0,
    ),
    "saturation": SLOSpec(
        kind="saturation",
        hold_window_seconds=180.0,
        query="p95_latency_s",
        max_threshold=0.5,
    ),
}


@dataclass(frozen=True)
class VerificationResult:
    """Outcome of SLO hold-window verification."""

    passed: bool
    reason: str
    samples_checked: int
    rolled_back: bool = False
    insufficient_evidence: bool = False
    halted: bool = False


def check_metric_sanity(value: Any) -> tuple[bool, str]:
    """Reject NaN, inf, bool, None, or negative metric values as insufficient evidence."""
    if value is None or isinstance(value, bool):
        return False, "insufficient_evidence"
    if not isinstance(value, (int, float)) or not math.isfinite(value) or value < 0:
        return False, "insufficient_evidence"
    return True, "ok"


class Verifier:
    """Polls SLO probes during a hold window and triggers automatic rollback on failure."""

    def __init__(
        self,
        backend: ClusterBackend,
        actuator: ToolActuator,
        *,
        time_compression: float = 1.0,
        poll_interval_seconds: float = 30.0,
    ) -> None:
        self.backend = backend
        self.actuator = actuator
        self.time_compression = max(1.0, time_compression)
        self.poll_interval_seconds = poll_interval_seconds

    def verify(
        self,
        kind: ScenarioKind,
        *,
        namespace: str,
        target: str,
        write_id: str | None,
        budget: IncidentBudget,
        policy: PolicyConfig,
        kill_switch: KillSwitch,
        audit_logger: AuditLogger,
        incident_id: str,
        on_sample: Any | None = None,
    ) -> VerificationResult:
        """Poll SLO probes over the hold window; auto-rollback on kill, failure, or bad metrics."""
        spec = SLO_SPECS[kind]
        num_polls = max(2, int(spec.hold_window_seconds / self.poll_interval_seconds))
        sleep_step = (
            (self.poll_interval_seconds / self.time_compression)
            if self.time_compression < 10000
            else 0.0
        )

        for i in range(num_polls):
            try:
                kill_switch.assert_not_killed()
            except KillSwitchActive as exc:
                rolled = self._auto_rollback(
                    write_id,
                    budget=budget,
                    policy=policy,
                    audit_logger=audit_logger,
                    incident_id=incident_id,
                )
                audit_logger.append(
                    event_type="kill_during_verify",
                    incident_id=incident_id,
                    payload={"reason": str(exc), "write_id": write_id, "rolled_back": rolled},
                )
                return VerificationResult(
                    passed=False,
                    reason=f"Halted during verification: {exc}",
                    samples_checked=i + 1,
                    rolled_back=rolled,
                    halted=True,
                )

            val = self.backend.query_prometheus(spec.query)
            sane, sanity_reason = check_metric_sanity(val)
            if not sane:
                rolled = self._auto_rollback(
                    write_id,
                    budget=budget,
                    policy=policy,
                    audit_logger=audit_logger,
                    incident_id=incident_id,
                )
                return VerificationResult(
                    passed=False,
                    reason=sanity_reason,
                    samples_checked=i + 1,
                    rolled_back=rolled,
                    insufficient_evidence=True,
                )

            assert val is not None
            if on_sample is not None:
                sample_payload: dict[str, Any] = {
                    "query": spec.query,
                    "value": val,
                    "threshold": spec.max_threshold,
                    "sample_index": i + 1,
                    "phase": "post",
                    "error_rate": val if spec.query == "error_rate" else self.backend.query_prometheus("error_rate"),
                    "p95": val if spec.query == "p95_latency_s" else self.backend.query_prometheus("p95_latency_s"),
                }
                on_sample(sample_payload)
            failed_slo = spec.max_threshold is not None and val > spec.max_threshold
            if kind == "crash_loop":
                pods = self.backend.get_pods(namespace)
                target_pods = [p for p in pods if target in str(p.get("name", ""))]
                if not target_pods or not all(p.get("ready") for p in target_pods):
                    failed_slo = True

            if kind == "oom":
                deps = self.backend.get_deployments(namespace)
                dep = next((d for d in deps if d.get("name") == target), None)
                mem_used = self.backend.query_prometheus("memory_usage_mi")
                sane_mem, _ = check_metric_sanity(mem_used)
                if not sane_mem or dep is None or (
                    mem_used is not None and mem_used >= dep["memory_limit_mi"]
                ):
                    failed_slo = True

            if failed_slo:
                rolled = self._auto_rollback(
                    write_id,
                    budget=budget,
                    policy=policy,
                    audit_logger=audit_logger,
                    incident_id=incident_id,
                )
                return VerificationResult(
                    passed=False,
                    reason=f"SLO probe '{spec.query}' failed (value={val}, threshold={spec.max_threshold}).",
                    samples_checked=i + 1,
                    rolled_back=rolled,
                )

            if sleep_step > 0 and i < num_polls - 1:
                time.sleep(sleep_step)

        audit_logger.append(
            event_type="slo_verified",
            incident_id=incident_id,
            payload={"kind": kind, "samples": num_polls, "query": spec.query},
        )
        return VerificationResult(
            passed=True,
            reason=f"SLO '{spec.query}' held for {spec.hold_window_seconds:.0f}s.",
            samples_checked=num_polls,
        )

    def _auto_rollback(
        self,
        write_id: str | None,
        *,
        budget: IncidentBudget,
        policy: PolicyConfig,
        audit_logger: AuditLogger,
        incident_id: str,
    ) -> bool:
        if not write_id:
            return False
        res = self.actuator.rollback_write(
            write_id,
            budget=budget,
            policy=policy,
            audit_logger=audit_logger,
            incident_id=incident_id,
        )
        return res.rolled_back
