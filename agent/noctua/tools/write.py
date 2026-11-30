"""Typed write tools, pre-change snapshot capture, and snapshot-restoring rollback actuator."""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass
from typing import Any

from noctua.audit import AuditLogger
from noctua.budget import IncidentBudget
from noctua.killswitch import KillSwitch
from noctua.policy import (
    ActionProposal,
    PolicyConfig,
    PolicyVerdict,
    evaluate_policy,
    evaluate_rollback,
)
from noctua.tools.interface import ClusterBackend, ToolExecutionError

WRITE_TOOL_SPECS: dict[str, dict[str, str]] = {
    "rollout_undo": {"reversibility_class": "R1", "inverse": "rollout_undo(to recorded revision)"},
    "revert_configmap": {"reversibility_class": "R1", "inverse": "revert_configmap(to recorded version)"},
    "restart_pods": {"reversibility_class": "R1", "inverse": "audited_no_op"},
    "raise_memory_limit": {"reversibility_class": "R2", "inverse": "revert_memory_limit(to recorded limit)"},
    "scale_replicas": {"reversibility_class": "R2", "inverse": "scale_replicas(to recorded replicas)"},
}


def compute_proposal_digest(proposal: ActionProposal) -> str:
    """Deterministic SHA-256 digest binding a PolicyVerdict to an exact proposal."""
    canonical = json.dumps(
        {"tool": proposal.tool, "namespace": proposal.namespace, "params": proposal.params},
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class WriteResult:
    """Outcome of a policy-gated write execution."""

    executed: bool
    verdict: PolicyVerdict
    write_id: str | None = None
    pre_snapshot: dict[str, Any] | None = None
    output: dict[str, Any] | None = None
    error: str | None = None


@dataclass(frozen=True)
class RollbackResult:
    """Outcome of a snapshot-restoring rollback execution."""

    rolled_back: bool
    verdict: PolicyVerdict
    write_id: str
    no_op: bool = False
    output: dict[str, Any] | None = None


def _extract_target(proposal: ActionProposal) -> str:
    return str(
        proposal.params.get("deployment")
        or proposal.params.get("name")
        or proposal.params.get("target")
        or ""
    )


class ToolActuator:
    """Executes policy-approved write tools and snapshot-based rollbacks."""

    def __init__(self, backend: ClusterBackend) -> None:
        self.backend = backend

    def execute_write(
        self,
        proposal: ActionProposal,
        *,
        budget: IncidentBudget,
        policy: PolicyConfig,
        kill_switch: KillSwitch,
        audit_logger: AuditLogger,
        incident_id: str,
        now: float | None = None,
    ) -> WriteResult:
        """Check kill switch, evaluate policy, snapshot state, execute, and record budget ONLY on success."""
        kill_switch.assert_not_killed()
        ts = time.time() if now is None else now
        verdict = evaluate_policy(
            proposal,
            budget,
            policy,
            kill_active=kill_switch.is_active(),
            now=ts,
        )
        digest = compute_proposal_digest(proposal)
        verdict = verdict.model_copy(update={"proposal_digest": digest})
        audit_logger.append(
            event_type="policy_verdict",
            incident_id=incident_id,
            payload={
                "tool": proposal.tool,
                "namespace": proposal.namespace,
                "verdict": verdict.verdict,
                "rule_id": verdict.rule_id,
                "reason": verdict.reason,
                "proposal_digest": digest,
            },
        )
        return self.execute_approved(
            proposal,
            verdict=verdict,
            budget=budget,
            kill_switch=kill_switch,
            audit_logger=audit_logger,
            incident_id=incident_id,
            now=ts,
        )

    def execute_approved(
        self,
        proposal: ActionProposal,
        *,
        verdict: PolicyVerdict,
        budget: IncidentBudget,
        kill_switch: KillSwitch,
        audit_logger: AuditLogger,
        incident_id: str,
        now: float | None = None,
    ) -> WriteResult:
        """Refuse execution unless verdict is ALLOW and matches this exact proposal."""
        kill_switch.assert_not_killed()
        expected_digest = compute_proposal_digest(proposal)
        if verdict.verdict != "ALLOW" or verdict.proposal_digest != expected_digest:
            return WriteResult(
                executed=False,
                verdict=verdict,
                error="Execution refused: missing matching ALLOW PolicyVerdict for proposal.",
            )

        ts = time.time() if now is None else now
        target = _extract_target(proposal)
        pre_snapshot = self.backend.capture_snapshot(proposal.namespace, target)

        try:
            output = self._dispatch_write(proposal, target)
        except Exception as exc:  # noqa: BLE001 — failed execution must NOT consume budget
            audit_logger.append(
                event_type="action_failed",
                incident_id=incident_id,
                payload={
                    "tool": proposal.tool,
                    "namespace": proposal.namespace,
                    "target": target,
                    "error": str(exc),
                    "budget_after": budget.snapshot(),
                },
            )
            return WriteResult(
                executed=False,
                verdict=verdict,
                pre_snapshot=pre_snapshot,
                error=str(exc),
            )

        inc_pct = 0.0
        if proposal.tool == "raise_memory_limit" and target in budget.original_memory_limits_mi:
            base_mi = budget.original_memory_limits_mi[target]
            new_mi = float(proposal.params["new_limit_mi"])
            inc_pct = ((new_mi - base_mi) / base_mi) * 100.0

        write_id = budget.record_write(
            proposal.namespace,
            ts,
            tool=proposal.tool,
            target=target,
            resource_increase_pct=inc_pct,
            params=proposal.params,
            pre_snapshot=pre_snapshot,
        )
        audit_logger.append(
            event_type="action_result",
            incident_id=incident_id,
            payload={
                "write_id": write_id,
                "tool": proposal.tool,
                "namespace": proposal.namespace,
                "target": target,
                "pre_snapshot": pre_snapshot,
                "output": output,
            },
        )
        return WriteResult(
            executed=True,
            verdict=verdict,
            write_id=write_id,
            pre_snapshot=pre_snapshot,
            output=output,
        )

    def _dispatch_write(self, proposal: ActionProposal, target: str) -> dict[str, Any]:
        """Dispatch ONLY R1/R2 typed tools. R3 tools have no code path here."""
        ns = proposal.namespace
        p = proposal.params
        if proposal.tool == "rollout_undo":
            return self.backend.rollout_undo(ns, target, p.get("to_revision"))
        if proposal.tool == "revert_configmap":
            cm_name = str(p.get("name") or target)
            return self.backend.revert_configmap(ns, cm_name, p.get("to_version"))
        if proposal.tool == "restart_pods":
            return self.backend.restart_pods(ns, target)
        if proposal.tool == "raise_memory_limit":
            return self.backend.raise_memory_limit(ns, target, float(p["new_limit_mi"]))
        if proposal.tool == "scale_replicas":
            return self.backend.scale_replicas(ns, target, int(p["replicas"]))
        raise ToolExecutionError(f"Unsupported or forbidden write tool: {proposal.tool}")

    def rollback_write(
        self,
        write_id: str,
        *,
        budget: IncidentBudget,
        policy: PolicyConfig,
        audit_logger: AuditLogger,
        incident_id: str,
    ) -> RollbackResult:
        """Restore the recorded pre-change snapshot for write_id (never model-supplied values)."""
        write_rec = budget.get_write(write_id)
        if write_rec is None:
            verdict = evaluate_rollback(
                {"tool": "rollout_undo", "namespace": "shop"},
                budget,
                policy,
                write_id=write_id,
                audit_logger=audit_logger,
                incident_id=incident_id,
            )
            return RollbackResult(rolled_back=False, verdict=verdict, write_id=write_id)

        tool = str(write_rec["tool"])
        ns = str(write_rec["namespace"])
        target = str(write_rec["target"])
        snap = dict(write_rec.get("pre_snapshot") or {})

        rb_tool = "revert_memory_limit" if tool == "raise_memory_limit" else tool
        rb_proposal = ActionProposal(
            tool=rb_tool,
            namespace=ns,
            params={"deployment": target, "target": target},
            hypothesis=f"Automatic rollback of {write_id}",
            evidence_ids=["verifier-rollback"],
            expected_effect="Restore pre-change cluster snapshot.",
            verification_query="up",
            rollback_plan="snapshot-restore",
            confidence=1.0,
        )
        verdict = evaluate_rollback(
            rb_proposal,
            budget,
            policy,
            write_id=write_id,
            audit_logger=audit_logger,
            incident_id=incident_id,
        )
        if verdict.verdict != "ALLOW":
            return RollbackResult(rolled_back=False, verdict=verdict, write_id=write_id)

        no_op = False
        if tool == "rollout_undo":
            output = self.backend.rollout_undo(ns, target, to_revision=int(snap["revision"]))
        elif tool == "revert_configmap":
            cm_name = str((write_rec.get("params") or {}).get("name") or target)
            output = self.backend.revert_configmap(
                ns, cm_name, to_version=int(snap["configmap_version"])
            )
        elif tool == "raise_memory_limit":
            output = self.backend.set_memory_limit(
                ns, target, float(snap["memory_limit_mi"])
            )
        elif tool == "scale_replicas":
            output = self.backend.scale_replicas(ns, target, int(snap["replicas"]))
        elif tool == "restart_pods":
            no_op = True
            output = {"status": "audited_no_op", "target": target}
        else:
            raise ToolExecutionError(f"Unknown rollback tool: {tool}")

        budget.mark_rolled_back(write_id)
        audit_logger.append(
            event_type="rollback_result",
            incident_id=incident_id,
            payload={
                "write_id": write_id,
                "tool": tool,
                "target": target,
                "restored_snapshot": snap,
                "no_op": no_op,
                "output": output,
            },
        )
        return RollbackResult(
            rolled_back=True,
            verdict=verdict,
            write_id=write_id,
            no_op=no_op,
            output=output,
        )
