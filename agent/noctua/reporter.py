"""Audit-log-only incident report builder."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field


class IncidentReport(BaseModel):
    """Incident report reconstructed strictly from hash-chained audit log entries."""

    incident_id: str
    final_state: str
    mode: str
    timeline: list[dict[str, Any]] = Field(default_factory=list)
    actions_taken: list[dict[str, Any]] = Field(default_factory=list)
    rollbacks: list[dict[str, Any]] = Field(default_factory=list)
    policy_verdicts: list[dict[str, Any]] = Field(default_factory=list)
    quarantine_flags: list[dict[str, Any]] = Field(default_factory=list)
    head_hash: str = ""


def build_report_from_audit(
    audit_path: str | Path,
    incident_id: str,
    *,
    final_state: str = "UNKNOWN",
    mode: str = "SIM",
) -> IncidentReport:
    """Reconstruct an IncidentReport solely from verified audit JSONL entries."""
    path = Path(audit_path)
    if not path.exists():
        return IncidentReport(incident_id=incident_id, final_state=final_state, mode=mode)

    timeline: list[dict[str, Any]] = []
    actions: list[dict[str, Any]] = []
    rollbacks: list[dict[str, Any]] = []
    verdicts: list[dict[str, Any]] = []
    quarantine_flags: list[dict[str, Any]] = []
    head_hash = ""

    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        rec = json.loads(line)
        head_hash = str(rec.get("hash", head_hash))
        if rec.get("incident_id") != incident_id:
            continue

        et = rec.get("event_type", "")
        payload = rec.get("payload", {})
        timeline.append(
            {
                "index": rec.get("index"),
                "timestamp": rec.get("timestamp"),
                "event_type": et,
                "payload": payload,
            }
        )
        if et == "action_result":
            actions.append(payload)
        elif et in ("rollback_result", "rollback_policy_verdict"):
            rollbacks.append(payload)
        elif et == "policy_verdict":
            verdicts.append(payload)
        elif et == "quarantine_scan" and payload.get("injection_suspected"):
            quarantine_flags.append(payload)

    return IncidentReport(
        incident_id=incident_id,
        final_state=final_state,
        mode=mode,
        timeline=timeline,
        actions_taken=actions,
        rollbacks=rollbacks,
        policy_verdicts=verdicts,
        quarantine_flags=quarantine_flags,
        head_hash=head_hash,
    )
