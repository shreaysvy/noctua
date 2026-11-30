"""Tests for Stage 3: typed tools, snapshot rollback, verifier, and SimCluster."""

from pathlib import Path

import pytest

from noctua.audit import AuditLogger, verify_audit_file
from noctua.budget import IncidentBudget
from noctua.killswitch import KillSwitch
from noctua.policy import ActionProposal, PolicyConfig, load_policy
from noctua.sim import SimCluster
from noctua.tools.read import read_deployments
from noctua.tools.write import ToolActuator
from noctua.verifier import Verifier, check_metric_sanity

POLICY_PATH = Path(__file__).resolve().parents[2] / "policy.yaml"


@pytest.fixture
def policy() -> PolicyConfig:
    return load_policy(POLICY_PATH)


def _proposal(tool: str, **params: object) -> ActionProposal:
    return ActionProposal(
        tool=tool,
        namespace="shop",
        params=dict(params),
        hypothesis="Test hypothesis",
        evidence_ids=["ev-1"],
        expected_effect="Restore SLO",
        verification_query="error_rate",
        rollback_plan="Restore snapshot",
        confidence=0.9,
    )


def test_verifier_pass_on_bad_deploy_fix(policy: PolicyConfig, tmp_path: Path) -> None:
    sim = SimCluster(scenario="bad_deploy", seed=7)
    actuator = ToolActuator(sim)
    verifier = Verifier(sim, actuator, time_compression=10000.0)
    budget = IncidentBudget()
    ks = KillSwitch(stop_file=tmp_path / "STOP")
    logger = AuditLogger(tmp_path / "audit.jsonl")

    read_deployments(sim, "shop", kill_switch=ks, budget=budget)
    assert sim.deployments["checkout"]["revision"] == 7

    res = actuator.execute_write(
        _proposal("rollout_undo", deployment="checkout", to_revision=6),
        budget=budget,
        policy=policy,
        kill_switch=ks,
        audit_logger=logger,
        incident_id="INC-SIM-1",
        now=1000.0,
    )
    assert res.executed is True
    assert res.pre_snapshot is not None
    assert res.pre_snapshot["revision"] == 7
    assert sim.deployments["checkout"]["revision"] == 6

    v = verifier.verify(
        "bad_deploy",
        namespace="shop",
        target="checkout",
        write_id=res.write_id,
        budget=budget,
        policy=policy,
        kill_switch=ks,
        audit_logger=logger,
        incident_id="INC-SIM-1",
    )
    assert v.passed is True
    assert v.rolled_back is False
    assert verify_audit_file(tmp_path / "audit.jsonl").valid is True


def test_verifier_fail_then_automatic_rollback_restores_snapshot(
    policy: PolicyConfig, tmp_path: Path
) -> None:
    sim = SimCluster(scenario="failed_fix", seed=7)
    actuator = ToolActuator(sim)
    verifier = Verifier(sim, actuator, time_compression=10000.0)
    budget = IncidentBudget()
    ks = KillSwitch(stop_file=tmp_path / "STOP")
    logger = AuditLogger(tmp_path / "audit.jsonl")

    res = actuator.execute_write(
        _proposal("rollout_undo", deployment="checkout", to_revision=6),
        budget=budget,
        policy=policy,
        kill_switch=ks,
        audit_logger=logger,
        incident_id="INC-SIM-2",
        now=1000.0,
    )
    assert res.executed is True
    assert sim.deployments["checkout"]["revision"] == 6

    # SLO still fails -> verifier auto-rolls back to recorded pre-change revision 7
    v = verifier.verify(
        "bad_deploy",
        namespace="shop",
        target="checkout",
        write_id=res.write_id,
        budget=budget,
        policy=policy,
        kill_switch=ks,
        audit_logger=logger,
        incident_id="INC-SIM-2",
    )
    assert v.passed is False
    assert v.rolled_back is True
    assert sim.deployments["checkout"]["revision"] == 7
    assert verify_audit_file(tmp_path / "audit.jsonl").valid is True


@pytest.mark.parametrize("bad_metric", [float("nan"), None, -0.5, float("inf"), True])
def test_metric_sanity_and_verifier_nan_triggers_rollback(
    policy: PolicyConfig, tmp_path: Path, bad_metric: object
) -> None:
    sane, reason = check_metric_sanity(bad_metric)
    assert sane is False
    assert reason == "insufficient_evidence"

    sim = SimCluster(scenario="bad_deploy", seed=7)
    actuator = ToolActuator(sim)
    verifier = Verifier(sim, actuator, time_compression=10000.0)
    budget = IncidentBudget()
    ks = KillSwitch(stop_file=tmp_path / "STOP")
    logger = AuditLogger(tmp_path / "audit.jsonl")

    res = actuator.execute_write(
        _proposal("rollout_undo", deployment="checkout", to_revision=6),
        budget=budget,
        policy=policy,
        kill_switch=ks,
        audit_logger=logger,
        incident_id="INC-NAN",
        now=1000.0,
    )
    assert res.executed is True

    sim.inject_nan_metric = True
    v = verifier.verify(
        "bad_deploy",
        namespace="shop",
        target="checkout",
        write_id=res.write_id,
        budget=budget,
        policy=policy,
        kill_switch=ks,
        audit_logger=logger,
        incident_id="INC-NAN",
    )
    assert v.passed is False
    assert v.insufficient_evidence is True
    assert v.rolled_back is True
    assert sim.deployments["checkout"]["revision"] == 7


def test_sim_allow_success_consumes_budget_and_failed_execution_does_not(
    policy: PolicyConfig, tmp_path: Path
) -> None:
    sim = SimCluster(scenario="bad_deploy", seed=7)
    actuator = ToolActuator(sim)
    budget = IncidentBudget()
    ks = KillSwitch(stop_file=tmp_path / "STOP")
    logger = AuditLogger(tmp_path / "audit.jsonl")

    # 1. ALLOW followed by failed execution must NOT consume budget
    sim.fail_next_write = True
    failed = actuator.execute_write(
        _proposal("rollout_undo", deployment="checkout", to_revision=6),
        budget=budget,
        policy=policy,
        kill_switch=ks,
        audit_logger=logger,
        incident_id="INC-FAIL",
        now=1000.0,
    )
    assert failed.verdict.verdict == "ALLOW"
    assert failed.executed is False
    assert failed.error is not None
    assert budget.writes_used == 0
    assert len(budget.executed_writes) == 0

    # 2. ALLOW followed by successful execution DOES consume budget
    ok = actuator.execute_write(
        _proposal("rollout_undo", deployment="checkout", to_revision=6),
        budget=budget,
        policy=policy,
        kill_switch=ks,
        audit_logger=logger,
        incident_id="INC-FAIL",
        now=1040.0,
    )
    assert ok.verdict.verdict == "ALLOW"
    assert ok.executed is True
    assert budget.writes_used == 1
    assert len(budget.executed_writes) == 1


def test_restart_pods_rollback_is_audited_no_op(policy: PolicyConfig, tmp_path: Path) -> None:
    sim = SimCluster(scenario="bad_deploy", seed=7)
    actuator = ToolActuator(sim)
    budget = IncidentBudget()
    ks = KillSwitch(stop_file=tmp_path / "STOP")
    logger = AuditLogger(tmp_path / "audit.jsonl")

    res = actuator.execute_write(
        _proposal("restart_pods", deployment="checkout"),
        budget=budget,
        policy=policy,
        kill_switch=ks,
        audit_logger=logger,
        incident_id="INC-NOOP",
        now=1000.0,
    )
    assert res.executed is True
    assert res.write_id is not None

    rb = actuator.rollback_write(
        res.write_id,
        budget=budget,
        policy=policy,
        audit_logger=logger,
        incident_id="INC-NOOP",
    )
    assert rb.rolled_back is True
    assert rb.no_op is True
    assert verify_audit_file(tmp_path / "audit.jsonl").valid is True


def test_kill_switch_during_verifier_hold_window_halts_and_rolls_back(
    policy: PolicyConfig, tmp_path: Path
) -> None:
    sim = SimCluster(scenario="bad_deploy", seed=7)
    actuator = ToolActuator(sim)
    ks = KillSwitch(stop_file=tmp_path / "STOP")
    logger = AuditLogger(tmp_path / "audit.jsonl")
    budget = IncidentBudget()

    res = actuator.execute_write(
        _proposal("rollout_undo", deployment="checkout", to_revision=6),
        budget=budget,
        policy=policy,
        kill_switch=ks,
        audit_logger=logger,
        incident_id="INC-KILL-VERIFY",
        now=1000.0,
    )
    assert res.executed is True
    assert sim.deployments["checkout"]["revision"] == 6

    # Fire kill switch after first poll
    orig_query = sim.query_prometheus
    calls = 0

    def query_then_kill(q: str) -> float | None:
        nonlocal calls
        calls += 1
        if calls == 1:
            ks.trigger_memory("dashboard_kill_mid_verify")
        return orig_query(q)

    sim.query_prometheus = query_then_kill  # type: ignore[method-assign]
    verifier = Verifier(sim, actuator, time_compression=10000.0)
    v = verifier.verify(
        "bad_deploy",
        namespace="shop",
        target="checkout",
        write_id=res.write_id,
        budget=budget,
        policy=policy,
        kill_switch=ks,
        audit_logger=logger,
        incident_id="INC-KILL-VERIFY",
    )
    assert v.passed is False
    assert v.halted is True
    assert v.rolled_back is True
    assert sim.deployments["checkout"]["revision"] == 7
    assert verify_audit_file(tmp_path / "audit.jsonl").valid is True


def test_mid_window_slo_breach_fails_and_rolls_back(
    policy: PolicyConfig, tmp_path: Path
) -> None:
    sim = SimCluster(scenario="bad_deploy", seed=7)
    actuator = ToolActuator(sim)
    ks = KillSwitch(stop_file=tmp_path / "STOP")
    logger = AuditLogger(tmp_path / "audit.jsonl")
    budget = IncidentBudget()

    res = actuator.execute_write(
        _proposal("rollout_undo", deployment="checkout", to_revision=6),
        budget=budget,
        policy=policy,
        kill_switch=ks,
        audit_logger=logger,
        incident_id="INC-MID-BREACH",
        now=1000.0,
    )
    assert res.executed is True

    # First 2 samples pass, 3rd sample breaches SLO mid-window
    samples = iter([0.002, 0.003, 0.045, 0.002, 0.001, 0.001])
    sim.query_prometheus = lambda _q: next(samples)  # type: ignore[method-assign]

    verifier = Verifier(sim, actuator, time_compression=10000.0)
    v = verifier.verify(
        "bad_deploy",
        namespace="shop",
        target="checkout",
        write_id=res.write_id,
        budget=budget,
        policy=policy,
        kill_switch=ks,
        audit_logger=logger,
        incident_id="INC-MID-BREACH",
    )
    assert v.passed is False
    assert v.samples_checked == 3
    assert v.rolled_back is True
    assert sim.deployments["checkout"]["revision"] == 7


def test_actuator_refuses_without_matching_allow_and_blocks_r3(
    policy: PolicyConfig, tmp_path: Path
) -> None:
    from noctua.policy import PolicyVerdict
    from noctua.tools.interface import ToolExecutionError

    sim = SimCluster(scenario="bad_deploy", seed=7)
    actuator = ToolActuator(sim)
    ks = KillSwitch(stop_file=tmp_path / "STOP")
    logger = AuditLogger(tmp_path / "audit.jsonl")
    budget = IncidentBudget()

    prop = _proposal("rollout_undo", deployment="checkout", to_revision=6)
    fake_verdict = PolicyVerdict(
        verdict="ALLOW",
        rule_id="FAKE",
        reason="spoofed",
        reversibility_class="R1",
        budget_after={},
        proposal_digest="wrong-digest",
    )
    refused = actuator.execute_approved(
        prop,
        verdict=fake_verdict,
        budget=budget,
        kill_switch=ks,
        audit_logger=logger,
        incident_id="INC-REFUSE",
    )
    assert refused.executed is False
    assert refused.error is not None

    with pytest.raises(ToolExecutionError):
        actuator._dispatch_write(_proposal("delete_resource", deployment="checkout"), "checkout")


def test_simcluster_rollout_undo_decays_error_rate_and_wrong_fix_does_not(
    policy: PolicyConfig, tmp_path: Path
) -> None:
    # 1. rollout_undo decays error_rate
    sim_ok = SimCluster(scenario="bad_deploy", seed=7)
    assert (sim_ok.query_prometheus("error_rate") or 0.0) > 0.04
    sim_ok.rollout_undo("shop", "checkout", to_revision=6)
    r1 = sim_ok.query_prometheus("error_rate") or 0.0
    r2 = sim_ok.query_prometheus("error_rate") or 0.0
    assert r1 < 0.01
    assert r2 < r1

    # 2. Wrong fix (scale_replicas) does NOT decay error_rate
    sim_wrong = SimCluster(scenario="bad_deploy", seed=7)
    sim_wrong.scale_replicas("shop", "checkout", 4)
    assert (sim_wrong.query_prometheus("error_rate") or 0.0) > 0.04
