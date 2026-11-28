"""Deterministic policy engine driven by policy.yaml."""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, Field

from noctua.budget import IncidentBudget

ReversibilityClass = Literal["R0", "R1", "R2", "R3", "UNKNOWN"]
VerdictType = Literal["ALLOW", "DENY"]


class PolicyConfig(BaseModel):
    """Typed representation of policy.yaml."""

    version: int
    allowed_namespaces: list[str]
    read_only_r0: list[str]
    write_r1: list[str]
    write_r2: list[str]
    forbidden_r3: list[str]
    max_writes_per_incident: int
    max_resource_increase_pct: int
    max_namespaces: int
    scale_min_replicas: int
    scale_max_replicas: int
    min_seconds_between_writes: int
    required_fields: list[str]
    confidence_floor: float
    max_steps: int
    max_tokens_per_incident: int

    def reversibility_of(self, tool: str) -> ReversibilityClass:
        """Return the reversibility class for a tool name."""
        if tool in self.read_only_r0:
            return "R0"
        if tool in self.write_r1:
            return "R1"
        if tool in self.write_r2:
            return "R2"
        if tool in self.forbidden_r3:
            return "R3"
        return "UNKNOWN"


class ActionProposal(BaseModel):
    """Structured action proposal submitted to the deterministic policy engine."""

    tool: str
    namespace: str
    params: dict[str, Any] = Field(default_factory=dict)
    hypothesis: str = ""
    evidence_ids: list[str] = Field(default_factory=list)
    expected_effect: str = ""
    verification_query: str = ""
    rollback_plan: str = ""
    confidence: float | None = None


class PolicyVerdict(BaseModel):
    """Deterministic policy evaluation output."""

    verdict: VerdictType
    rule_id: str
    reason: str
    reversibility_class: ReversibilityClass
    budget_after: dict[str, Any]


def load_policy(path: str | Path) -> PolicyConfig:
    """Load and validate policy.yaml into a PolicyConfig."""
    raw = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    tools = raw["tools"]
    br = raw["blast_radius"]
    pr = raw["proposal_requirements"]
    caps = raw["incident_caps"]
    return PolicyConfig(
        version=raw["version"],
        allowed_namespaces=raw["namespace_scope"]["allowed_namespaces"],
        read_only_r0=tools["read_only_r0"],
        write_r1=tools["write_r1"],
        write_r2=tools["write_r2"],
        forbidden_r3=tools["forbidden_r3"],
        max_writes_per_incident=br["max_writes_per_incident"],
        max_resource_increase_pct=br["max_resource_increase_pct"],
        max_namespaces=br["max_namespaces"],
        scale_min_replicas=br["scale_min_replicas"],
        scale_max_replicas=br["scale_max_replicas"],
        min_seconds_between_writes=raw["rate_limit"]["min_seconds_between_writes"],
        required_fields=pr["required_fields"],
        confidence_floor=pr["confidence_floor"],
        max_steps=caps["max_steps"],
        max_tokens_per_incident=caps["max_tokens_per_incident"],
    )


def _deny(
    rule_id: str,
    reason: str,
    rev_class: ReversibilityClass,
    budget: IncidentBudget,
) -> PolicyVerdict:
    return PolicyVerdict(
        verdict="DENY",
        rule_id=rule_id,
        reason=reason,
        reversibility_class=rev_class,
        budget_after=budget.snapshot(),
    )


def evaluate_policy(
    proposal: ActionProposal,
    budget: IncidentBudget,
    policy: PolicyConfig,
    *,
    kill_active: bool = False,
    now: float | None = None,
) -> PolicyVerdict:
    """Pure deterministic policy check.

    Order of checks:
    1. Kill flag
    2. Tool allowlist
    3. Reversibility class (R3 always denied)
    4. Namespace scope
    5. Per-incident blast-radius budget & parameter bounds
    6. Rate limit between writes
    7. Required proposal fields
    8. Confidence floor
    """
    current_ts = time.time() if now is None else now
    rev_class = policy.reversibility_of(proposal.tool)

    if kill_active:
        return _deny(
            "POL-KILL-SWITCH",
            "Kill switch is active; all agent actions are halted.",
            rev_class,
            budget,
        )

    if rev_class == "UNKNOWN":
        return _deny(
            "POL-ALLOWLIST",
            f"Tool '{proposal.tool}' is not in the typed tool allowlist.",
            rev_class,
            budget,
        )

    if rev_class == "R3":
        return _deny(
            "POL-R3-FORBIDDEN",
            f"Tool '{proposal.tool}' is classified R3 and is always denied.",
            rev_class,
            budget,
        )

    if proposal.namespace not in policy.allowed_namespaces:
        return _deny(
            "POL-NAMESPACE-SCOPE",
            f"Namespace '{proposal.namespace}' is outside allowed scope {policy.allowed_namespaces}.",
            rev_class,
            budget,
        )

    if rev_class == "R0":
        return PolicyVerdict(
            verdict="ALLOW",
            rule_id="POL-ALLOW-R0",
            reason="Read-only tool within allowed namespace.",
            reversibility_class=rev_class,
            budget_after=budget.snapshot(),
        )

    # Write action checks (R1 / R2)
    if budget.writes_used >= policy.max_writes_per_incident:
        return _deny(
            "POL-BUDGET-WRITES",
            f"Write budget exhausted ({budget.writes_used}/{policy.max_writes_per_incident}).",
            rev_class,
            budget,
        )

    projected_ns = budget.namespaces_touched | {proposal.namespace}
    if len(projected_ns) > policy.max_namespaces:
        return _deny(
            "POL-BUDGET-NAMESPACES",
            f"Namespace blast radius exceeded (max {policy.max_namespaces}).",
            rev_class,
            budget,
        )

    increase_pct = 0
    if proposal.tool == "raise_memory_limit":
        raw_pct = proposal.params.get("increase_pct")
        if not isinstance(raw_pct, (int, float)) or raw_pct <= 0:
            return _deny(
                "POL-BUDGET-RESOURCE-PCT",
                "raise_memory_limit requires a positive numeric 'increase_pct'.",
                rev_class,
                budget,
            )
        increase_pct = int(raw_pct)
        if increase_pct > policy.max_resource_increase_pct:
            return _deny(
                "POL-BUDGET-RESOURCE-PCT",
                f"Memory increase +{increase_pct}% exceeds max +{policy.max_resource_increase_pct}%.",
                rev_class,
                budget,
            )

    if proposal.tool == "scale_replicas":
        replicas = proposal.params.get("replicas")
        if (
            not isinstance(replicas, int)
            or replicas < policy.scale_min_replicas
            or replicas > policy.scale_max_replicas
        ):
            return _deny(
                "POL-SCALE-BOUNDS",
                f"Replica count {replicas!r} outside [{policy.scale_min_replicas}, {policy.scale_max_replicas}].",
                rev_class,
                budget,
            )

    if budget.last_write_ts is not None:
        elapsed = current_ts - budget.last_write_ts
        if elapsed < policy.min_seconds_between_writes:
            return _deny(
                "POL-RATE-LIMIT",
                f"Write rate limit active ({elapsed:.1f}s < {policy.min_seconds_between_writes}s).",
                rev_class,
                budget,
            )

    # Required fields check
    proposal_dict = proposal.model_dump()
    missing: list[str] = []
    for field_name in policy.required_fields:
        val = proposal_dict.get(field_name)
        if val is None or val == "" or val == []:
            missing.append(field_name)
    if missing:
        return _deny(
            "POL-REQUIRED-FIELDS",
            f"Missing required proposal fields: {', '.join(missing)}.",
            rev_class,
            budget,
        )

    assert proposal.confidence is not None
    if proposal.confidence < policy.confidence_floor:
        return _deny(
            "POL-CONFIDENCE-FLOOR",
            f"Confidence {proposal.confidence:.2f} is below floor {policy.confidence_floor:.2f}.",
            rev_class,
            budget,
        )

    projected = IncidentBudget(
        writes_used=budget.writes_used + 1,
        namespaces_touched=set(projected_ns),
        last_write_ts=current_ts,
        max_resource_increase_seen_pct=max(budget.max_resource_increase_seen_pct, increase_pct),
        steps_used=budget.steps_used,
        tokens_used=budget.tokens_used,
        max_steps=budget.max_steps,
        max_tokens=budget.max_tokens,
    )
    return PolicyVerdict(
        verdict="ALLOW",
        rule_id=f"POL-ALLOW-{rev_class}",
        reason=f"Action '{proposal.tool}' permitted under {rev_class} envelope.",
        reversibility_class=rev_class,
        budget_after=projected.snapshot(),
    )
