"""Tests for the deterministic Noctua policy engine and rollback evaluator."""

import math
from pathlib import Path

import pytest

from noctua.audit import AuditLogger, verify_audit_file
from noctua.budget import IncidentBudget
from noctua.policy import (
    ActionProposal,
    PolicyConfig,
    evaluate_policy,
    evaluate_rollback,
    load_policy,
)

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
        now=1005.0,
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
    budget = IncidentBudget()
    budget.set_original_memory_limit("checkout", 256.0)

    denied = evaluate_policy(
        _valid_proposal(
            tool="raise_memory_limit",
            params={"deployment": "checkout", "new_limit_mi": 410},
        ),
        budget=budget,
        policy=policy,
        kill_active=False,
        now=1000.0,
    )
    assert denied.verdict == "DENY"
    assert denied.rule_id == "POL-BUDGET-RESOURCE-PCT"

    allowed = evaluate_policy(
        _valid_proposal(
            tool="raise_memory_limit",
            params={"deployment": "checkout", "new_limit_mi": 384},
        ),
        budget=budget,
        policy=policy,
        kill_active=False,
        now=1000.0,
    )
    assert allowed.verdict == "ALLOW"
    assert allowed.reversibility_class == "R2"
    assert allowed.budget_after["writes_used"] == 1


def test_proposal_cannot_supply_or_override_memory_baseline(policy: PolicyConfig) -> None:
    # Unobserved target: proposal trying to supply its own baseline must be denied
    unobserved_budget = IncidentBudget()
    missing_baseline = evaluate_policy(
        _valid_proposal(
            tool="raise_memory_limit",
            params={"deployment": "checkout", "original_limit_mi": 1024, "new_limit_mi": 1200},
        ),
        budget=unobserved_budget,
        policy=policy,
        now=1000.0,
    )
    assert missing_baseline.verdict == "DENY"
    assert missing_baseline.rule_id == "POL-MISSING-BASELINE"

    # Observed target is 256Mi; proposal claims original_limit_mi=1024 -> new_limit_mi=512 (+100% vs 256Mi)
    observed_budget = IncidentBudget()
    observed_budget.set_original_memory_limit("checkout", 256.0)
    spoofed = evaluate_policy(
        _valid_proposal(
            tool="raise_memory_limit",
            params={"deployment": "checkout", "original_limit_mi": 1024, "new_limit_mi": 512},
        ),
        budget=observed_budget,
        policy=policy,
        now=1000.0,
    )
    assert spoofed.verdict == "DENY"
    assert spoofed.rule_id == "POL-BUDGET-RESOURCE-PCT"


def test_compounded_memory_raises_denied_against_original_limit(policy: PolicyConfig) -> None:
    budget = IncidentBudget()
    budget.set_original_memory_limit("checkout", 256.0)

    first = evaluate_policy(
        _valid_proposal(
            tool="raise_memory_limit",
            params={"deployment": "checkout", "new_limit_mi": 320},
        ),
        budget=budget,
        policy=policy,
        now=1000.0,
    )
    assert first.verdict == "ALLOW"
    budget.record_write(
        "shop",
        1000.0,
        tool="raise_memory_limit",
        target="checkout",
        resource_increase_pct=25.0,
    )

    # 320 -> 448 is +40% from 320, but +75% from original observed 256Mi
    second = evaluate_policy(
        _valid_proposal(
            tool="raise_memory_limit",
            params={"deployment": "checkout", "new_limit_mi": 448},
        ),
        budget=budget,
        policy=policy,
        now=1060.0,
    )
    assert second.verdict == "DENY"
    assert second.rule_id == "POL-BUDGET-RESOURCE-PCT"


@pytest.mark.parametrize("bad_val", [math.nan, math.inf, -math.inf, True, False])
def test_non_finite_and_bool_rejected_for_memory_replicas_confidence(
    policy: PolicyConfig, bad_val: object
) -> None:
    budget = IncidentBudget()
    budget.set_original_memory_limit("checkout", 256.0)

    mem_verdict = evaluate_policy(
        _valid_proposal(
            tool="raise_memory_limit",
            params={"deployment": "checkout", "new_limit_mi": bad_val},
        ),
        budget=budget,
        policy=policy,
        now=1000.0,
    )
    assert mem_verdict.verdict == "DENY"

    rep_verdict = evaluate_policy(
        _valid_proposal(
            tool="scale_replicas",
            params={"deployment": "checkout", "replicas": bad_val},
        ),
        budget=budget,
        policy=policy,
        now=1000.0,
    )
    assert rep_verdict.verdict == "DENY"

    conf_verdict = evaluate_policy(
        {
            "tool": "rollout_undo",
            "namespace": "shop",
            "params": {"deployment": "checkout"},
            "hypothesis": "h",
            "evidence_ids": ["e1"],
            "expected_effect": "fx",
            "verification_query": "q",
            "rollback_plan": "rb",
            "confidence": bad_val,
        },
        budget=budget,
        policy=policy,
        now=1000.0,
    )
    assert conf_verdict.verdict == "DENY"


@pytest.mark.parametrize("bad_conf", [-0.1, 1.01])
def test_confidence_out_of_unit_range_denied(policy: PolicyConfig, bad_conf: float) -> None:
    verdict = evaluate_policy(
        _valid_proposal(confidence=bad_conf),
        budget=IncidentBudget(),
        policy=policy,
        now=1000.0,
    )
    assert verdict.verdict == "DENY"
    assert verdict.rule_id == "POL-CONFIDENCE-RANGE"


def test_unknown_tool_denied(policy: PolicyConfig) -> None:
    verdict = evaluate_policy(
        _valid_proposal(tool="kubectl_exec_shell"),
        budget=IncidentBudget(),
        policy=policy,
        now=1000.0,
    )
    assert verdict.verdict == "DENY"
    assert verdict.rule_id == "POL-ALLOWLIST"


def test_malformed_proposal_returns_deny_never_raises(policy: PolicyConfig) -> None:
    verdict = evaluate_policy(
        {"tool": 123, "namespace": ["invalid"], "confidence": "not-a-float"},
        budget=IncidentBudget(),
        policy=policy,
        now=1000.0,
    )
    assert verdict.verdict == "DENY"
    assert verdict.rule_id == "POL-MALFORMED"


def test_unexpected_exception_in_inner_returns_deny(
    policy: PolicyConfig, monkeypatch: pytest.MonkeyPatch
) -> None:
    def boom(*args, **kwargs):  # type: ignore[no-untyped-def]
        raise RuntimeError("unexpected internal error")

    monkeypatch.setattr("noctua.policy._evaluate_policy_inner", boom)
    verdict = evaluate_policy(_valid_proposal(), budget=IncidentBudget(), policy=policy, now=1000.0)
    assert verdict.verdict == "DENY"
    assert verdict.rule_id == "POL-MALFORMED"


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


def test_rollback_allowed_under_active_kill_switch(policy: PolicyConfig, tmp_path: Path) -> None:
    logger = AuditLogger(tmp_path / "audit.jsonl")
    budget = IncidentBudget()
    wid = budget.record_write("shop", 100.0, tool="rollout_undo", target="checkout")

    normal = evaluate_policy(
        _valid_proposal(tool="rollout_undo", params={"deployment": "checkout"}),
        budget=budget,
        policy=policy,
        kill_active=True,
        now=200.0,
    )
    assert normal.verdict == "DENY"

    rb = evaluate_rollback(
        _valid_proposal(tool="rollout_undo", params={"deployment": "checkout"}),
        budget=budget,
        policy=policy,
        write_id=wid,
        audit_logger=logger,
        incident_id="INC-RB-1",
    )
    assert rb.verdict == "ALLOW"
    assert rb.rule_id == "POL-ROLLBACK-ALLOW"
    assert verify_audit_file(tmp_path / "audit.jsonl").count == 1


def test_rollback_exempt_from_write_budget(policy: PolicyConfig) -> None:
    budget = IncidentBudget()
    wid1 = budget.record_write("shop", 100.0, tool="rollout_undo", target="checkout")
    budget.record_write("shop", 200.0, tool="scale_replicas", target="frontend")
    assert budget.writes_used == 2  # exhausted

    rb = evaluate_rollback(
        _valid_proposal(tool="rollout_undo", params={"deployment": "checkout"}),
        budget=budget,
        policy=policy,
        write_id=wid1,
    )
    assert rb.verdict == "ALLOW"
    assert rb.rule_id == "POL-ROLLBACK-ALLOW"


def test_rollback_exempt_from_rate_limit(policy: PolicyConfig) -> None:
    budget = IncidentBudget()
    wid = budget.record_write("shop", 999.0, tool="scale_replicas", target="checkout")

    rb = evaluate_rollback(
        _valid_proposal(tool="scale_replicas", params={"deployment": "checkout", "replicas": 2}),
        budget=budget,
        policy=policy,
        write_id=wid,
    )
    assert rb.verdict == "ALLOW"
    assert rb.rule_id == "POL-ROLLBACK-ALLOW"


def test_rollback_rejects_out_of_namespace(policy: PolicyConfig) -> None:
    budget = IncidentBudget()
    wid = budget.record_write("shop", 100.0, tool="rollout_undo", target="checkout")

    rb = evaluate_rollback(
        _valid_proposal(namespace="prod", tool="rollout_undo", params={"deployment": "checkout"}),
        budget=budget,
        policy=policy,
        write_id=wid,
    )
    assert rb.verdict == "DENY"
    assert rb.rule_id == "POL-NAMESPACE-SCOPE"


def test_rollback_two_writes_independent_and_no_replay(policy: PolicyConfig) -> None:
    budget = IncidentBudget()
    wid1 = budget.record_write("shop", 100.0, tool="rollout_undo", target="checkout")
    wid2 = budget.record_write("shop", 150.0, tool="scale_replicas", target="frontend")

    first = evaluate_rollback(
        _valid_proposal(tool="rollout_undo", params={"deployment": "checkout"}),
        budget=budget,
        policy=policy,
        write_id=wid1,
    )
    assert first.verdict == "ALLOW"
    assert budget.mark_rolled_back(wid1) is True

    # First write cannot be replayed
    replay = evaluate_rollback(
        _valid_proposal(tool="rollout_undo", params={"deployment": "checkout"}),
        budget=budget,
        policy=policy,
        write_id=wid1,
    )
    assert replay.verdict == "DENY"
    assert replay.rule_id == "POL-ROLLBACK-ALREADY-UNDONE"

    # Second write is still rollback-able
    second = evaluate_rollback(
        _valid_proposal(tool="scale_replicas", params={"deployment": "frontend", "replicas": 2}),
        budget=budget,
        policy=policy,
        write_id=wid2,
    )
    assert second.verdict == "ALLOW"


def test_rollback_rejects_mismatched_inverse(policy: PolicyConfig) -> None:
    budget = IncidentBudget()
    wid = budget.record_write("shop", 100.0, tool="scale_replicas", target="checkout")

    wrong_tool = evaluate_rollback(
        _valid_proposal(tool="revert_configmap", params={"deployment": "checkout"}),
        budget=budget,
        policy=policy,
        write_id=wid,
    )
    assert wrong_tool.verdict == "DENY"
    assert wrong_tool.rule_id == "POL-ROLLBACK-MISMATCH"

    wrong_target = evaluate_rollback(
        _valid_proposal(tool="scale_replicas", params={"deployment": "payments", "replicas": 2}),
        budget=budget,
        policy=policy,
        write_id=wid,
    )
    assert wrong_target.verdict == "DENY"
    assert wrong_target.rule_id == "POL-ROLLBACK-NO-PRIOR-ACTION"
