"""LLM-backed planner implementing the same Planner interface as RuleBasedPlanner."""

from __future__ import annotations

import json

from noctua.llm.adapters import call_with_retry
from noctua.llm.interface import LLMClient, LLMError
from noctua.planner import PlannerDecision, PlannerInput

PLANNER_SYSTEM_PROMPT = """You are Noctua, an autonomous Kubernetes incident-response planner.
You receive ONLY sanitized structured facts, deployment state, metrics, and remaining blast-radius budget.
Return strict JSON matching PlannerDecision:
{
  "escalate": bool,
  "escalation_reason": str,
  "ruled_out": [str],
  "proposal": {
    "tool": "rollout_undo|revert_configmap|restart_pods|raise_memory_limit|scale_replicas",
    "namespace": "shop",
    "params": {...},
    "hypothesis": str,
    "evidence_ids": [str],
    "expected_effect": str,
    "verification_query": str,
    "rollback_plan": str,
    "confidence": float
  } | null
}
Never propose R3 tools or namespaces outside 'shop'. If evidence is insufficient or no safe fix exists, set escalate=true."""


class LLMPlanner:
    """Model-agnostic planner with 20s timeout, 1 retry, and fail-safe escalation."""

    def __init__(
        self,
        client: LLMClient,
        *,
        scenario: str = "default",
        timeout: float = 20.0,
        backoff_seconds: float = 0.5,
    ) -> None:
        self.client = client
        self.scenario = scenario
        self.timeout = timeout
        self.backoff_seconds = backoff_seconds

    def plan(self, ctx: PlannerInput) -> PlannerDecision:
        user_payload = json.dumps(
            {
                "incident_id": ctx.incident_id,
                "namespace": ctx.namespace,
                "service": ctx.service,
                "alertname": ctx.alertname,
                "sanitized_facts": ctx.sanitized_facts,
                "deployments": ctx.deployments,
                "rollout_history": ctx.rollout_history,
                "metrics": ctx.metrics,
                "remaining_writes": ctx.remaining_writes,
            },
            sort_keys=True,
        )
        try:
            decision, resp = call_with_retry(
                self.client,
                PLANNER_SYSTEM_PROMPT,
                user_payload,
                PlannerDecision,
                timeout=self.timeout,
                backoff_seconds=self.backoff_seconds,
                scenario=self.scenario,
                role="planner",
            )
            tokens = resp.input_tokens + resp.output_tokens
            return decision.model_copy(
                update={"tokens_used": tokens, "cost_usd": resp.cost_usd}
            )
        except LLMError as exc:
            return PlannerDecision(
                escalate=True,
                escalation_reason=f"LLM planner failed; escalating safely ({exc}).",
                ruled_out=["llm_planner_error"],
            )
