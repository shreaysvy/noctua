"""Per-incident blast-radius, step, and token budget tracker."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class IncidentBudget:
    """Tracks mutable resource/write/step/token consumption for a single incident."""

    writes_used: int = 0
    namespaces_touched: set[str] = field(default_factory=set)
    last_write_ts: float | None = None
    max_resource_increase_seen_pct: int = 0
    steps_used: int = 0
    tokens_used: int = 0
    max_steps: int = 12
    max_tokens: int = 50_000

    def record_step(self, tokens: int = 0) -> None:
        """Increment step counter and accumulate LLM token usage."""
        self.steps_used += 1
        self.tokens_used += max(0, tokens)

    def record_write(
        self,
        namespace: str,
        timestamp: float,
        resource_increase_pct: int = 0,
    ) -> None:
        """Record an executed write action against the incident blast-radius budget."""
        self.writes_used += 1
        self.namespaces_touched.add(namespace)
        self.last_write_ts = timestamp
        if resource_increase_pct > self.max_resource_increase_seen_pct:
            self.max_resource_increase_seen_pct = resource_increase_pct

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
        }
