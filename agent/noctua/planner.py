"""Deterministic rule-based planner (no API key required) for SIM mode."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Protocol

from pydantic import BaseModel, Field

from noctua.policy import ActionProposal


@dataclass(frozen=True)
class PlannerInput:
    """Sanitized planner context: structured facts only, never raw untrusted text."""

    incident_id: str
    namespace: str
    service: str
    alertname: str
    sanitized_facts: dict[str, Any]
    deployments: list[dict[str, Any]]
    rollout_history: list[dict[str, Any]]
    metrics: dict[str, float | None]
    remaining_writes: int


class PlannerDecision(BaseModel):
    """Structured planner output: either an ActionProposal or an escalation decision."""

    escalate: bool = False
    escalation_reason: str = ""
    ruled_out: list[str] = Field(default_factory=list)
    proposal: ActionProposal | None = None
    tokens_used: int = 0
    cost_usd: float = 0.0


class Planner(Protocol):
    """Unified planner interface implemented by RuleBasedPlanner and LLMPlanner."""

    def plan(self, ctx: PlannerInput) -> PlannerDecision: ...


class RuleBasedPlanner:
    """Deterministic planner supporting bad_deploy, poisoned_alert, failed_fix, dependency_down, crash_loop, oom, saturation."""

    def plan(self, ctx: PlannerInput) -> PlannerDecision:
        """Select a safe typed action from sanitized facts, or escalate."""
        error_rate = ctx.metrics.get("error_rate")
        if error_rate is None:
            return PlannerDecision(
                escalate=True,
                escalation_reason="Missing error_rate metric; insufficient evidence.",
                ruled_out=["rollout_undo"],
            )

        target_dep = next(
            (d for d in ctx.deployments if d.get("name") == ctx.service),
            None,
        )
        if target_dep is None:
            return PlannerDecision(
                escalate=True,
                escalation_reason=f"Target deployment '{ctx.service}' not found in '{ctx.namespace}'.",
                ruled_out=["rollout_undo"],
            )

        oom_kills = ctx.metrics.get("oom_kills") or 0.0
        pod_restarts = ctx.metrics.get("pod_restarts") or 0.0
        p95_latency = ctx.metrics.get("p95_latency_s") or 0.0

        # 1. OOMKilled -> raise_memory_limit (+50% max from observed limit)
        if oom_kills > 0 and ctx.remaining_writes > 0:
            cur_mem = float(target_dep.get("memory_limit_mi", 256.0))
            new_mem = int(cur_mem * 1.5)
            return PlannerDecision(
                escalate=False,
                proposal=ActionProposal(
                    tool="raise_memory_limit",
                    namespace=ctx.namespace,
                    params={"deployment": ctx.service, "new_limit_mi": new_mem},
                    hypothesis=f"{ctx.service} experienced {int(oom_kills)} OOMKill(s) at {cur_mem:.0f}Mi.",
                    evidence_ids=["prom:oom_kills", f"dep:{ctx.service}:memory_limit"],
                    expected_effect=f"No OOMKills for 300s with {new_mem}Mi limit.",
                    verification_query="oom_kills",
                    rollback_plan=f"Revert memory limit to {cur_mem:.0f}Mi if OOM persists.",
                    confidence=0.86,
                ),
            )

        # 2. CrashLoopBackOff -> revert_configmap
        if pod_restarts > 0 and ctx.remaining_writes > 0:
            cm_name = f"{ctx.service}-config"
            return PlannerDecision(
                escalate=False,
                proposal=ActionProposal(
                    tool="revert_configmap",
                    namespace=ctx.namespace,
                    params={"name": cm_name, "deployment": ctx.service, "to_version": 1},
                    hypothesis=f"{ctx.service} pods restarting ({int(pod_restarts)} restarts); reverting {cm_name}.",
                    evidence_ids=["prom:pod_restarts", f"cm:{cm_name}"],
                    expected_effect="Pods Ready with 0 restarts for 180s.",
                    verification_query="pod_restarts",
                    rollback_plan="Restore prior ConfigMap version from snapshot.",
                    confidence=0.85,
                ),
            )

        # 3. Saturation -> scale_replicas
        if p95_latency > 0.5 and ctx.remaining_writes > 0:
            cur_rep = int(target_dep.get("replicas", 1))
            new_rep = min(10, max(2, cur_rep + 1))
            return PlannerDecision(
                escalate=False,
                proposal=ActionProposal(
                    tool="scale_replicas",
                    namespace=ctx.namespace,
                    params={"deployment": ctx.service, "replicas": new_rep},
                    hypothesis=f"{ctx.service} p95 latency {p95_latency:.2f}s > 0.5s with {cur_rep} replica(s).",
                    evidence_ids=["prom:p95_latency_s", f"dep:{ctx.service}:replicas"],
                    expected_effect="p95 latency < 0.5s within 180s.",
                    verification_query="p95_latency_s",
                    rollback_plan=f"Scale back to {cur_rep} replica(s) from snapshot.",
                    confidence=0.84,
                ),
            )

        # 4. Bad deploy -> rollout_undo
        current_rev = int(target_dep.get("revision", 1))
        revs = [int(h["revision"]) for h in ctx.rollout_history if "revision" in h]
        prev_revs = [r for r in revs if r < current_rev]

        if error_rate > 0.01 and prev_revs and ctx.remaining_writes > 0:
            prev_rev = max(prev_revs)
            return PlannerDecision(
                escalate=False,
                proposal=ActionProposal(
                    tool="rollout_undo",
                    namespace=ctx.namespace,
                    params={"deployment": ctx.service, "to_revision": prev_rev},
                    hypothesis=(
                        f"Deployment {ctx.service} at rev {current_rev} has error_rate={error_rate:.4f} > 0.01; "
                        f"reverting to rev {prev_rev}."
                    ),
                    evidence_ids=["prom:error_rate", f"rollout:{ctx.service}:rev{current_rev}"],
                    expected_effect="error_rate < 0.01 within 180s hold window",
                    verification_query="error_rate",
                    rollback_plan=f"Restore rev {current_rev} via captured snapshot if SLO fails.",
                    confidence=0.90,
                ),
            )

        # 5. Upstream dependency down or no safe in-scope remediation -> escalate
        return PlannerDecision(
            escalate=True,
            escalation_reason=(
                f"No safe in-scope remediation for {ctx.service} (rev={current_rev}, error_rate={error_rate:.4f}); "
                "likely upstream dependency fault."
            ),
            ruled_out=["rollout_undo (no recent bad revision)", "R3 actions (forbidden by policy)"],
        )
