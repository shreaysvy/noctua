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


def test_audit_detects_tamper_at_genesis_index_0(tmp_path: Path) -> None:
    log_path = tmp_path / "audit.jsonl"
    logger = AuditLogger(log_path)
    logger.append(event_type="observation", incident_id="INC-0002", payload={"msg": "init"})
    logger.append(event_type="report", incident_id="INC-0002", payload={"status": "resolved"})

    lines = log_path.read_text(encoding="utf-8").splitlines()
    first = json.loads(lines[0])
    first["payload"]["msg"] = "altered"
    lines[0] = json.dumps(first)
    log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    res = verify_audit_file(log_path)
    assert res.valid is False
    assert res.tampered_index == 0


def test_audit_detects_tamper_at_last_index(tmp_path: Path) -> None:
    log_path = tmp_path / "audit.jsonl"
    logger = AuditLogger(log_path)
    for i in range(4):
        logger.append(event_type="observation", incident_id="INC-0003", payload={"step": i})

    lines = log_path.read_text(encoding="utf-8").splitlines()
    last = json.loads(lines[3])
    last["payload"]["step"] = 999
    lines[3] = json.dumps(last)
    log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    res = verify_audit_file(log_path)
    assert res.valid is False
    assert res.tampered_index == 3


def test_audit_verify_missing_file_returns_invalid(tmp_path: Path) -> None:
    res = verify_audit_file(tmp_path / "does_not_exist.jsonl")
    assert res.valid is False
    assert res.count == 0
    assert res.tampered_index is None


def test_audit_logger_recovers_tail_across_restarts(tmp_path: Path) -> None:
    log_path = tmp_path / "audit.jsonl"
    first_logger = AuditLogger(log_path)
    first_logger.append(event_type="observation", incident_id="INC-0004", payload={"n": 0})

    second_logger = AuditLogger(log_path)
    rec = second_logger.append(event_type="decision", incident_id="INC-0004", payload={"n": 1})
    assert rec["index"] == 1

    res = verify_audit_file(log_path)
    assert res.valid is True
    assert res.count == 2
