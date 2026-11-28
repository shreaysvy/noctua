"""Tests for per-incident blast-radius and token/step budget tracking."""

from noctua.budget import IncidentBudget


def test_budget_tracks_writes_steps_and_tokens() -> None:
    b = IncidentBudget(max_steps=12, max_tokens=50000)
    b.record_step(tokens=1200)
    b.record_write(namespace="shop", timestamp=100.0, resource_increase_pct=25)

    assert b.writes_used == 1
    assert b.steps_used == 1
    assert b.tokens_used == 1200
    assert b.namespaces_touched == {"shop"}
    assert b.max_resource_increase_seen_pct == 25
    assert b.caps_exceeded() is False

    b.record_step(tokens=49000)
    assert b.caps_exceeded() is True
