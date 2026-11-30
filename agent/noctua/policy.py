"""Deterministic policy engine driven by policy.yaml."""

from __future__ import annotations

import math
import time
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, Field

from noctua.audit import AuditLogger
from noctua.budget import IncidentBudget

ReversibilityClass = Literal["R0", "R1", "R2", "R3", "UNKNOWN"]
VerdictType = Literal["ALLOW", "DENY"]

_INVERSE_TOOL_MAP: dict[str, set[str]] = {
    "rollout_undo": {"rollout_undo"},
    "revert_configmap": {"revert_configmap"},
    "restart_pods": {"restart_pods"},
    "raise_memory_limit": {"raise_memory_limit", "revert_memory_limit"},
    "scale_replicas": {"scale_replicas"},
}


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
    proposal_digest: str = ""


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


def _is_finite_number(val: Any) -> bool:
    """Return True iff val is an int or float (not bool) and is finite."""
    return isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(val)


def _is_strict_int(val: Any) -> bool:
    """Return True iff val is an int and not a bool."""
    return isinstance(val, int) and not isinstance(val, bool)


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


def _coerce_proposal(raw: ActionProposal | dict[str, Any]) -> ActionProposal:
    if isinstance(raw, ActionProposal):
        if raw.confidence is not None and isinstance(raw.confidence, bool):
            raise ValueError("confidence must be a float, not bool")
        return raw
    if isinstance(raw, dict):
        conf = raw.get("confidence")
        if conf is not None and isinstance(conf, bool):
            raise ValueError("confidence must be a float, not bool")
        return ActionProposal.model_validate(raw)
    raise TypeError(f"Unsupported proposal type: {type(raw).__name__}")


def evaluate_policy(
    proposal: ActionProposal | dict[str, Any],
    budget: IncidentBudget,
    policy: PolicyConfig,
    *,
    kill_active: bool = False,
    now: float | None = None,
) -> PolicyVerdict:
    """Pure deterministic policy check. Never raises; any error returns DENY (POL-MALFORMED)."""
    try:
        parsed = _coerce_proposal(proposal)
        return _evaluate_policy_inner(
            parsed,
            budget,
            policy,
            kill_active=kill_active,
            now=now,
        )
    except Exception as exc:  # noqa: BLE001 — fail-closed boundary
        return _deny(
            "POL-MALFORMED",
            f"Malformed action proposal: {exc}",
            "UNKNOWN",
            budget,
        )


def _evaluate_policy_inner(
    proposal: ActionProposal,
    budget: IncidentBudget,
    policy: PolicyConfig,
    *,
    kill_active: bool,
    now: float | None,
) -> PolicyVerdict:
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

    increase_pct = 0.0
    if proposal.tool == "raise_memory_limit":
        target = str(proposal.params.get("deployment") or proposal.params.get("target") or "")
        new_param = proposal.params.get("new_limit_mi")

        if "increase_pct" in proposal.params and not _is_finite_number(
            proposal.params["increase_pct"]
        ):
            return _deny(
                "POL-BUDGET-RESOURCE-PCT",
                "raise_memory_limit 'increase_pct' must be a finite number (not bool/NaN/inf).",
                rev_class,
                budget,
            )

        if target not in budget.original_memory_limits_mi:
            return _deny(
                "POL-MISSING-BASELINE",
                f"Original memory limit for '{target}' must be observed from cluster/sim before raising.",
                rev_class,
                budget,
            )

        if not _is_finite_number(new_param):
            return _deny(
                "POL-BUDGET-RESOURCE-PCT",
                "raise_memory_limit requires finite numeric 'new_limit_mi'.",
                rev_class,
                budget,
            )

        baseline_mi = budget.original_memory_limits_mi[target]
        new_mi = float(new_param)
        if baseline_mi <= 0 or new_mi <= baseline_mi:
            return _deny(
                "POL-BUDGET-RESOURCE-PCT",
                "raise_memory_limit requires positive observed baseline and new_limit_mi > baseline.",
                rev_class,
                budget,
            )

        increase_pct = ((new_mi - baseline_mi) / baseline_mi) * 100.0
        if increase_pct > policy.max_resource_increase_pct:
            return _deny(
                "POL-BUDGET-RESOURCE-PCT",
                f"Memory increase +{increase_pct:.1f}% from observed {baseline_mi:.0f}Mi exceeds max +{policy.max_resource_increase_pct}%.",
                rev_class,
                budget,
            )

    if proposal.tool == "scale_replicas":
        replicas = proposal.params.get("replicas")
        if (
            not _is_strict_int(replicas)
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

    conf = proposal.confidence
    if not _is_finite_number(conf) or conf < 0.0 or conf > 1.0:
        return _deny(
            "POL-CONFIDENCE-RANGE",
            f"Confidence {conf!r} must be a finite number in [0.0, 1.0].",
            rev_class,
            budget,
        )

    if conf < policy.confidence_floor:
        return _deny(
            "POL-CONFIDENCE-FLOOR",
            f"Confidence {conf:.2f} is below floor {policy.confidence_floor:.2f}.",
            rev_class,
            budget,
        )

    projected = IncidentBudget(
        writes_used=budget.writes_used + 1,
        namespaces_touched=set(projected_ns),
        last_write_ts=current_ts,
        max_resource_increase_seen_pct=max(budget.max_resource_increase_seen_pct, increase_pct),
        original_memory_limits_mi=dict(budget.original_memory_limits_mi),
        executed_writes=list(budget.executed_writes),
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


def evaluate_rollback(
    proposal: ActionProposal | dict[str, Any],
    budget: IncidentBudget,
    policy: PolicyConfig,
    *,
    write_id: str,
    audit_logger: AuditLogger | None = None,
    incident_id: str = "unknown",
) -> PolicyVerdict:
    """Evaluate a rollback action for a specific executed write_id.

    - Exempt from write budget, rate limit, and kill switch.
    - Enforces namespace scope and tool allowlist.
    - Only allows inverting the specific write_id if it has not yet been rolled back.
    - Always audited when an AuditLogger is provided.
    """
    try:
        parsed = _coerce_proposal(proposal)
    except Exception as exc:  # noqa: BLE001
        verdict = _deny("POL-MALFORMED", f"Malformed rollback proposal: {exc}", "UNKNOWN", budget)
        _audit_rollback(audit_logger, incident_id, None, write_id, verdict)
        return verdict

    rev_class = policy.reversibility_of(parsed.tool)
    if rev_class in ("UNKNOWN", "R3"):
        verdict = _deny(
            "POL-ROLLBACK-FORBIDDEN",
            f"Tool '{parsed.tool}' cannot be used as a rollback operation.",
            rev_class,
            budget,
        )
        _audit_rollback(audit_logger, incident_id, parsed, write_id, verdict)
        return verdict

    if parsed.namespace not in policy.allowed_namespaces:
        verdict = _deny(
            "POL-NAMESPACE-SCOPE",
            f"Rollback namespace '{parsed.namespace}' is outside allowed scope.",
            rev_class,
            budget,
        )
        _audit_rollback(audit_logger, incident_id, parsed, write_id, verdict)
        return verdict

    write_rec = budget.get_write(write_id)
    if write_rec is None:
        verdict = _deny(
            "POL-ROLLBACK-NO-PRIOR-ACTION",
            f"Rollback denied: write_id '{write_id}' not found in incident history.",
            rev_class,
            budget,
        )
        _audit_rollback(audit_logger, incident_id, parsed, write_id, verdict)
        return verdict

    target = str(parsed.params.get("deployment") or parsed.params.get("target") or "")
    if write_rec.get("namespace") != parsed.namespace or (
        write_rec.get("target") and write_rec.get("target") != target
    ):
        verdict = _deny(
            "POL-ROLLBACK-NO-PRIOR-ACTION",
            f"Rollback target/namespace mismatch for write_id '{write_id}'.",
            rev_class,
            budget,
        )
        _audit_rollback(audit_logger, incident_id, parsed, write_id, verdict)
        return verdict

    allowed_inverses = _INVERSE_TOOL_MAP.get(str(write_rec.get("tool")), set())
    if parsed.tool not in allowed_inverses:
        verdict = _deny(
            "POL-ROLLBACK-MISMATCH",
            f"Rollback tool '{parsed.tool}' does not invert '{write_rec.get('tool')}'.",
            rev_class,
            budget,
        )
        _audit_rollback(audit_logger, incident_id, parsed, write_id, verdict)
        return verdict

    if write_rec.get("rolled_back"):
        verdict = _deny(
            "POL-ROLLBACK-ALREADY-UNDONE",
            f"Rollback denied: write_id '{write_id}' was already rolled back.",
            rev_class,
            budget,
        )
        _audit_rollback(audit_logger, incident_id, parsed, write_id, verdict)
        return verdict

    verdict = PolicyVerdict(
        verdict="ALLOW",
        rule_id="POL-ROLLBACK-ALLOW",
        reason=f"Rollback '{parsed.tool}' inverts write_id '{write_id}' (exempt from budget/rate/kill).",
        reversibility_class=rev_class,
        budget_after=budget.snapshot(),
    )
    _audit_rollback(audit_logger, incident_id, parsed, write_id, verdict)
    return verdict


def _audit_rollback(
    audit_logger: AuditLogger | None,
    incident_id: str,
    proposal: ActionProposal | None,
    write_id: str,
    verdict: PolicyVerdict,
) -> None:
    if audit_logger is None:
        return
    audit_logger.append(
        event_type="rollback_policy_verdict",
        incident_id=incident_id,
        payload={
            "write_id": write_id,
            "tool": proposal.tool if proposal else None,
            "namespace": proposal.namespace if proposal else None,
            "verdict": verdict.verdict,
            "rule_id": verdict.rule_id,
            "reason": verdict.reason,
        },
    )
