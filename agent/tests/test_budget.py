"""Tests for per-incident blast-radius and token/step budget tracking."""

import pytest

from noctua.budget import IncidentBudget


def test_budget_tracks_writes_steps_and_tokens() -> None:
    b = IncidentBudget(max_steps=12, max_tokens=50000)
    b.record_step(tokens=1200)
    wid = b.record_write(
        "shop",
        100.0,
        tool="raise_memory_limit",
        target="checkout",
        resource_increase_pct=25.0,
    )

    assert wid.startswith("w-1-")
    assert b.writes_used == 1
    assert b.steps_used == 1
    assert b.tokens_used == 1200
    assert b.namespaces_touched == {"shop"}
    assert b.max_resource_increase_seen_pct == 25.0
    assert b.caps_exceeded() is False


def test_budget_step_cap_exceeded() -> None:
    b = IncidentBudget(max_steps=2, max_tokens=50000)
    b.record_step(tokens=100)
    assert b.caps_exceeded() is False
    b.record_step(tokens=100)
    assert b.caps_exceeded() is True


def test_budget_token_cap_exceeded() -> None:
    b = IncidentBudget(max_steps=12, max_tokens=1000)
    b.record_step(tokens=999)
    assert b.caps_exceeded() is False
    b.record_step(tokens=1)
    assert b.caps_exceeded() is True


def test_budget_records_original_memory_baseline_once() -> None:
    b = IncidentBudget()
    b.record_write(
        "shop",
        100.0,
        tool="raise_memory_limit",
        target="checkout",
        resource_increase_pct=25.0,
        original_memory_limit_mi=256.0,
    )
    b.record_write(
        "shop",
        150.0,
        tool="raise_memory_limit",
        target="checkout",
        resource_increase_pct=50.0,
        original_memory_limit_mi=320.0,
    )
    assert b.original_memory_limits_mi["checkout"] == 256.0
    assert len(b.executed_writes) == 2


def test_record_write_requires_tool_and_target() -> None:
    b = IncidentBudget()
    with pytest.raises(TypeError):
        b.record_write("shop", 100.0)  # type: ignore[call-arg]
    with pytest.raises(ValueError):
        b.record_write("shop", 100.0, tool="", target="checkout")
    with pytest.raises(ValueError):
        b.record_write("shop", 100.0, tool="rollout_undo", target="")
