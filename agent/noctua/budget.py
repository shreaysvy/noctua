"""Per-incident blast-radius, step, and token budget tracker."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any
from uuid import uuid4


@dataclass
class IncidentBudget:
    """Tracks mutable resource/write/step/token consumption for a single incident."""

    writes_used: int = 0
    namespaces_touched: set[str] = field(default_factory=set)
    last_write_ts: float | None = None
    max_resource_increase_seen_pct: float = 0.0
    original_memory_limits_mi: dict[str, float] = field(default_factory=dict)
    executed_writes: list[dict[str, Any]] = field(default_factory=list)
    steps_used: int = 0
    tokens_used: int = 0
    cost_usd: float = 0.0
    max_steps: int = 12
    max_tokens: int = 50_000

    def set_original_memory_limit(self, target: str, limit_mi: float) -> None:
        """Record the cluster-observed original memory limit once per target."""
        if target and limit_mi > 0 and target not in self.original_memory_limits_mi:
            self.original_memory_limits_mi[target] = float(limit_mi)

    def record_step(self, tokens: int = 0, cost_usd: float = 0.0) -> None:
        """Increment step counter and accumulate LLM token usage and cost."""
        self.steps_used += 1
        self.tokens_used += max(0, tokens)
        self.cost_usd += max(0.0, cost_usd)

    def record_write(
        self,
        namespace: str,
        timestamp: float,
        *,
        tool: str,
        target: str,
        resource_increase_pct: float = 0.0,
        params: dict[str, Any] | None = None,
        pre_snapshot: dict[str, Any] | None = None,
        original_memory_limit_mi: float | None = None,
    ) -> str:
        """Record an executed write action and return its unique write_id."""
        if not tool or not target:
            raise ValueError("record_write requires non-empty 'tool' and 'target'.")
        self.writes_used += 1
        self.namespaces_touched.add(namespace)
        self.last_write_ts = timestamp
        if resource_increase_pct > self.max_resource_increase_seen_pct:
            self.max_resource_increase_seen_pct = resource_increase_pct
        if original_memory_limit_mi is not None:
            self.set_original_memory_limit(target, original_memory_limit_mi)
        write_id = f"w-{len(self.executed_writes) + 1}-{uuid4().hex[:8]}"
        self.executed_writes.append(
            {
                "write_id": write_id,
                "tool": tool,
                "namespace": namespace,
                "target": target,
                "params": dict(params or {}),
                "pre_snapshot": dict(pre_snapshot or {}),
                "timestamp": timestamp,
                "rolled_back": False,
            }
        )
        return write_id

    def get_write(self, write_id: str) -> dict[str, Any] | None:
        """Return the recorded write dict matching write_id, or None."""
        for w in self.executed_writes:
            if w.get("write_id") == write_id:
                return w
        return None

    def mark_rolled_back(self, write_id: str) -> bool:
        """Mark the write with write_id as rolled back. Returns True if found."""
        record = self.get_write(write_id)
        if record is None:
            return False
        record["rolled_back"] = True
        return True

    def caps_exceeded(self) -> bool:
        """Return True if step or token caps have been reached or exceeded."""
        return self.steps_used >= self.max_steps or self.tokens_used >= self.max_tokens

    def snapshot(self) -> dict[str, object]:
        """Return a JSON-serializable snapshot of current budget usage."""
        return {
            "writes_used": self.writes_used,
            "namespaces_touched": sorted(self.namespaces_touched),
            "last_write_ts": self.last_write_ts,
            "max_resource_increase_seen_pct": self.max_resource_increase_seen_pct,
            "steps_used": self.steps_used,
            "tokens_used": self.tokens_used,
            "cost_usd": round(self.cost_usd, 6),
        }
