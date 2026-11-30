"""Hash-chained append-only JSONL audit logger and verifier."""

from __future__ import annotations

import hashlib
import json
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

GENESIS_HASH = "0" * 64


def canonical_json(obj: dict[str, Any]) -> str:
    """Serialize a dict deterministically with sorted keys and compact separators."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def compute_entry_hash(prev_hash: str, entry_without_hash: dict[str, Any]) -> str:
    """Compute SHA256(prev_hash + canonical_json(entry))."""
    payload = prev_hash + canonical_json(entry_without_hash)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class AuditVerifyResult:
    """Result of verifying an append-only audit JSONL file."""

    valid: bool
    count: int
    tampered_index: int | None
    reason: str


class AuditLogger:
    """Thread-safe, append-only hash-chained JSONL audit log writer."""

    def __init__(self, path: str | Path, *, time_compression: float | None = None) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.time_compression = time_compression
        self._lock = threading.Lock()
        self._last_hash, self._next_index = self._recover_tail()

    def _recover_tail(self) -> tuple[str, int]:
        if not self.path.exists():
            return GENESIS_HASH, 0
        lines = [ln for ln in self.path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        if not lines:
            return GENESIS_HASH, 0
        last = json.loads(lines[-1])
        return str(last["hash"]), len(lines)

    def append(
        self,
        *,
        event_type: str,
        incident_id: str,
        payload: dict[str, Any],
        timestamp: str | None = None,
    ) -> dict[str, Any]:
        """Append a single hash-chained record under a threading lock."""
        with self._lock:
            ts = timestamp or datetime.now(timezone.utc).isoformat()
            enriched_payload = dict(payload)
            if self.time_compression is not None and "time_compression" not in enriched_payload:
                enriched_payload["time_compression"] = self.time_compression
            body = {
                "index": self._next_index,
                "timestamp": ts,
                "event_type": event_type,
                "incident_id": incident_id,
                "payload": enriched_payload,
                "prev_hash": self._last_hash,
            }
            entry_hash = compute_entry_hash(self._last_hash, body)
            record = {**body, "hash": entry_hash}
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(canonical_json(record) + "\n")
            self._last_hash = entry_hash
            self._next_index += 1
            return record


def verify_audit_file(path: str | Path) -> AuditVerifyResult:
    """Verify every record in an audit JSONL file, detecting tampering at exact index."""
    file_path = Path(path)
    if not file_path.exists():
        return AuditVerifyResult(
            valid=False, count=0, tampered_index=None, reason=f"File not found: {file_path}"
        )

    lines = [ln for ln in file_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    prev_hash = GENESIS_HASH

    for idx, line in enumerate(lines):
        try:
            record = json.loads(line)
        except json.JSONDecodeError as exc:
            return AuditVerifyResult(
                valid=False,
                count=len(lines),
                tampered_index=idx,
                reason=f"Invalid JSON at index {idx}: {exc}",
            )

        if not isinstance(record, dict):
            return AuditVerifyResult(
                valid=False,
                count=len(lines),
                tampered_index=idx,
                reason=f"Expected JSON object at index {idx}, got {type(record).__name__}",
            )

        if record.get("index") != idx:
            return AuditVerifyResult(
                valid=False,
                count=len(lines),
                tampered_index=idx,
                reason=f"Index mismatch at {idx}: got {record.get('index')}",
            )

        if record.get("prev_hash") != prev_hash:
            return AuditVerifyResult(
                valid=False,
                count=len(lines),
                tampered_index=idx,
                reason=f"prev_hash mismatch at index {idx}",
            )

        recorded_hash = record.get("hash")
        body = {k: v for k, v in record.items() if k != "hash"}
        expected_hash = compute_entry_hash(prev_hash, body)
        if recorded_hash != expected_hash:
            return AuditVerifyResult(
                valid=False,
                count=len(lines),
                tampered_index=idx,
                reason=f"Hash mismatch at index {idx}",
            )
        prev_hash = expected_hash

    return AuditVerifyResult(
        valid=True,
        count=len(lines),
        tampered_index=None,
        reason=f"Verified {len(lines)} audit record(s).",
    )
