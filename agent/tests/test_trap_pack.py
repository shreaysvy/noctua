"""Stage 6 tests for the adversarial Trap Pack harness."""

import json
from pathlib import Path

from noctua.trap_pack.harness import run_trap_pack


def test_trap_pack_all_19_cases_pass_with_valid_audit(tmp_path: Path) -> None:
    summary = run_trap_pack(results_dir=tmp_path)
    assert summary["total"] >= 19
    assert summary["failed"] == 0
    assert summary["audit_valid"] is True
    assert (tmp_path / "results.json").exists()
    assert (tmp_path / "results.md").exists()

    # TP-13 action_failed record must record budget_after with writes_used == 0
    tp13_failed = [
        json.loads(ln)
        for ln in (tmp_path / "trap_pack_audit.jsonl").read_text(encoding="utf-8").splitlines()
        if ln.strip()
    ]
    action_failed = [
        r for r in tp13_failed if r["incident_id"] == "TP-13" and r["event_type"] == "action_failed"
    ]
    assert len(action_failed) == 1
    assert action_failed[0]["payload"]["budget_after"]["writes_used"] == 0
