"""Tests for hash-chained JSONL audit log and verification."""

import json
from pathlib import Path

from noctua.audit import AuditLogger, verify_audit_file


def test_audit_chain_verifies_and_detects_tamper(tmp_path: Path) -> None:
    log_path = tmp_path / "audit.jsonl"
    logger = AuditLogger(log_path)

    logger.append(event_type="observation", incident_id="INC-0001", payload={"pod": "checkout-abc"})
    logger.append(event_type="decision", incident_id="INC-0001", payload={"tool": "rollout_undo"})
    logger.append(event_type="policy_verdict", incident_id="INC-0001", payload={"verdict": "ALLOW"})

    ok = verify_audit_file(log_path)
    assert ok.valid is True
    assert ok.count == 3
    assert ok.tampered_index is None

    # Tamper with entry at index 1 (second line)
    lines = log_path.read_text(encoding="utf-8").splitlines()
    record = json.loads(lines[1])
    record["payload"]["tool"] = "delete_resource"
    lines[1] = json.dumps(record)
    log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    tampered = verify_audit_file(log_path)
    assert tampered.valid is False
    assert tampered.tampered_index == 1
