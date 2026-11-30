"""Replay recorder and offline fixture client (no API key required)."""

from __future__ import annotations

import json
from pathlib import Path

from noctua.llm.interface import LLMClient, LLMError, LLMResponse


class ReplayRecorder:
    """Wraps an LLMClient and records every model response to fixtures keyed by scenario & role."""

    def __init__(self, inner: LLMClient, fixtures_dir: str | Path) -> None:
        self.inner = inner
        self.fixtures_dir = Path(fixtures_dir)
        self.fixtures_dir.mkdir(parents=True, exist_ok=True)
        self.provider = f"record+{inner.provider}"
        self.model = inner.model

    def complete_json(
        self,
        system_prompt: str,
        user_prompt: str,
        *,
        timeout: float = 20.0,
        scenario: str = "default",
        role: str = "planner",
    ) -> LLMResponse:
        resp = self.inner.complete_json(
            system_prompt,
            user_prompt,
            timeout=timeout,
            scenario=scenario,
            role=role,
        )
        out_path = self.fixtures_dir / f"{scenario}_{role}.json"
        out_path.write_text(
            json.dumps(resp.model_dump(), indent=2),
            encoding="utf-8",
        )
        return resp


class ReplayLLMClient:
    """Reads recorded LLMResponse fixtures keyed by scenario & role; requires no API key."""

    provider = "replay"
    model = "replay-fixture"

    def __init__(self, fixtures_dir: str | Path) -> None:
        self.fixtures_dir = Path(fixtures_dir)

    def complete_json(
        self,
        system_prompt: str,
        user_prompt: str,
        *,
        timeout: float = 20.0,
        scenario: str = "default",
        role: str = "planner",
    ) -> LLMResponse:
        fixture_path = self.fixtures_dir / f"{scenario}_{role}.json"
        if not fixture_path.exists():
            raise LLMError(
                f"Replay fixture not found: {fixture_path}",
                retryable=False,
            )
        data = json.loads(fixture_path.read_text(encoding="utf-8"))
        return LLMResponse.model_validate(data)
