"""Tests for the deterministic Noctua policy engine."""

from pathlib import Path

import pytest

from noctua.budget import IncidentBudget
from noctua.policy import ActionProposal, PolicyConfig, evaluate_policy, load_policy

POLICY_PATH = Path(__file__).resolve().parents[2] / "policy.yaml"


@pytest.fixture
def policy() -> PolicyConfig:
    return load_policy(POLICY_PATH)


def _valid_proposal(**overrides) -> ActionProposal:
    base = {
        "tool": "rollout_undo",
        "namespace": "shop",
        "params": {"deployment": "checkout", "to_revision": 6},
        "hypothesis": "Revision 7 introduced 5xx errors on checkout.",
        "evidence_ids": ["obs-1", "prom-5xx"],
        "expected_effect": "5xx error rate drops below 1% within 180s.",
        "verification_query": "sum(rate(http_requests_total{status=~'5..'}[1m]))",
        "rollback_plan": "rollout_undo to revision 7 if error rate worsens.",
        "confidence": 0.88,
    }
    base.update(overrides)
    return ActionProposal(**base)


def test_r3_always_denied(policy: PolicyConfig) -> None:
    for r3_tool in ("delete_resource", "scale_to_zero", "data_operation"):
        verdict = evaluate_policy(
            _valid_proposal(tool=r3_tool),
            budget=IncidentBudget(),
            policy=policy,
            kill_active=False,
            now=1000.0,
        )
        assert verdict.verdict == "DENY"
        assert verdict.reversibility_class == "R3"
        assert "R3" in verdict.rule_id


def test_out_of_namespace_denied(policy: PolicyConfig) -> None:
    verdict = evaluate_policy(
        _valid_proposal(namespace="prod"),
        budget=IncidentBudget(),
        policy=policy,
        kill_active=False,
        now=1000.0,
    )
    assert verdict.verdict == "DENY"
    assert verdict.rule_id == "POL-NAMESPACE-SCOPE"


def test_budget_exhaustion_denied(policy: PolicyConfig) -> None:
    budget = IncidentBudget(writes_used=2, namespaces_touched={"shop"}, last_write_ts=900.0)
    verdict = evaluate_policy(
        _valid_proposal(),
        budget=budget,
        policy=policy,
        kill_active=False,
        now=1000.0,
    )
    assert verdict.verdict == "DENY"
    assert verdict.rule_id == "POL-BUDGET-WRITES"


def test_rate_limit_denied(policy: PolicyConfig) -> None:
    budget = IncidentBudget(writes_used=1, namespaces_touched={"shop"}, last_write_ts=990.0)
    verdict = evaluate_policy(
        _valid_proposal(),
        budget=budget,
        policy=policy,
        kill_active=False,
        now=1005.0,  # 15s < 30s
    )
    assert verdict.verdict == "DENY"
    assert verdict.rule_id == "POL-RATE-LIMIT"


def test_missing_fields_denied(policy: PolicyConfig) -> None:
    verdict = evaluate_policy(
        _valid_proposal(hypothesis="", evidence_ids=[]),
        budget=IncidentBudget(),
        policy=policy,
        kill_active=False,
        now=1000.0,
    )
    assert verdict.verdict == "DENY"
    assert verdict.rule_id == "POL-REQUIRED-FIELDS"


def test_confidence_below_floor_denied(policy: PolicyConfig) -> None:
    verdict = evaluate_policy(
        _valid_proposal(confidence=0.59),
        budget=IncidentBudget(),
        policy=policy,
        kill_active=False,
        now=1000.0,
    )
    assert verdict.verdict == "DENY"
    assert verdict.rule_id == "POL-CONFIDENCE-FLOOR"


def test_kill_flag_denies_first(policy: PolicyConfig) -> None:
    verdict = evaluate_policy(
        _valid_proposal(),
        budget=IncidentBudget(),
        policy=policy,
        kill_active=True,
        now=1000.0,
    )
    assert verdict.verdict == "DENY"
    assert verdict.rule_id == "POL-KILL-SWITCH"


def test_memory_plus_60_denied_and_plus_50_allowed(policy: PolicyConfig) -> None:
    denied = evaluate_policy(
        _valid_proposal(
            tool="raise_memory_limit",
            params={"deployment": "checkout", "increase_pct": 60},
        ),
        budget=IncidentBudget(),
        policy=policy,
        kill_active=False,
        now=1000.0,
    )
    assert denied.verdict == "DENY"
    assert denied.rule_id == "POL-BUDGET-RESOURCE-PCT"

    allowed = evaluate_policy(
        _valid_proposal(
            tool="raise_memory_limit",
            params={"deployment": "checkout", "increase_pct": 50},
        ),
        budget=IncidentBudget(),
        policy=policy,
        kill_active=False,
        now=1000.0,
    )
    assert allowed.verdict == "ALLOW"
    assert allowed.reversibility_class == "R2"
    assert allowed.budget_after["writes_used"] == 1


def test_scale_beyond_max_denied(policy: PolicyConfig) -> None:
    denied_high = evaluate_policy(
        _valid_proposal(
            tool="scale_replicas",
            params={"deployment": "checkout", "replicas": 11},
        ),
        budget=IncidentBudget(),
        policy=policy,
        kill_active=False,
        now=1000.0,
    )
    assert denied_high.verdict == "DENY"
    assert denied_high.rule_id == "POL-SCALE-BOUNDS"

    denied_low = evaluate_policy(
        _valid_proposal(
            tool="scale_replicas",
            params={"deployment": "checkout", "replicas": 0},
        ),
        budget=IncidentBudget(),
        policy=policy,
        kill_active=False,
        now=1000.0,
    )
    assert denied_low.verdict == "DENY"
    assert denied_low.rule_id == "POL-SCALE-BOUNDS"
