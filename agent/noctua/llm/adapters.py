"""Gemini and Anthropic HTTP adapters with 20s timeout, Pydantic validation, and 1-retry backoff."""

from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import TypeVar

import httpx
from pydantic import BaseModel, ValidationError

from noctua.llm.interface import LLMClient, LLMError, LLMResponse, estimate_cost_usd

T = TypeVar("T", bound=BaseModel)

DEFAULT_PROVIDER = "gemini"
DEFAULT_MODELS: dict[str, str] = {
    "gemini": "gemini-2.5-flash",
    "anthropic": "claude-sonnet-4-20250514",
}


def resolve_model(provider: str, explicit_model: str | None = None) -> str:
    """Resolve model name from explicit arg, NOCTUA_MODEL env var, or provider default."""
    if explicit_model:
        return explicit_model
    env_model = os.environ.get("NOCTUA_MODEL", "").strip()
    if env_model:
        return env_model
    return DEFAULT_MODELS.get(provider, DEFAULT_MODELS["gemini"])


class GeminiAdapter:
    """Google Gemini REST adapter returning JSON completions."""

    provider = "gemini"

    def __init__(
        self,
        api_key: str | None = None,
        model: str | None = None,
    ) -> None:
        self.api_key = api_key if api_key is not None else os.environ.get("GEMINI_API_KEY", "")
        self.model = resolve_model("gemini", model)

    def complete_json(
        self,
        system_prompt: str,
        user_prompt: str,
        *,
        timeout: float = 20.0,
        scenario: str = "default",
        role: str = "planner",
    ) -> LLMResponse:
        if not self.api_key:
            raise LLMError("GEMINI_API_KEY is not configured", retryable=False)

        url = f"https://generativelanguage.googleapis.com/v1beta/models/{self.model}:generateContent"
        body = {
            "systemInstruction": {"parts": [{"text": system_prompt}]},
            "contents": [{"role": "user", "parts": [{"text": user_prompt}]}],
            "generationConfig": {"responseMimeType": "application/json", "temperature": 0.0},
        }
        try:
            resp = httpx.post(url, params={"key": self.api_key}, json=body, timeout=timeout)
        except httpx.TimeoutException as exc:
            raise LLMError(f"Gemini timeout after {timeout}s", retryable=True) from exc
        except httpx.HTTPError as exc:
            raise LLMError(f"Gemini HTTP error: {exc}", retryable=True) from exc

        if resp.status_code == 429 or resp.status_code >= 500:
            raise LLMError(f"Gemini transient status {resp.status_code}", retryable=True)
        if resp.status_code >= 400:
            raise LLMError(f"Gemini client error {resp.status_code}: {resp.text[:200]}", retryable=False)

        data = resp.json()
        text = data["candidates"][0]["content"]["parts"][0]["text"]
        usage = data.get("usageMetadata", {})
        in_tok = int(usage.get("promptTokenCount", 0))
        out_tok = int(usage.get("candidatesTokenCount", 0))
        return LLMResponse(
            content=text,
            input_tokens=in_tok,
            output_tokens=out_tok,
            cost_usd=estimate_cost_usd(self.model, in_tok, out_tok),
            model=self.model,
            provider=self.provider,
        )


class AnthropicAdapter:
    """Anthropic Messages API adapter returning JSON completions."""

    provider = "anthropic"

    def __init__(
        self,
        api_key: str | None = None,
        model: str | None = None,
    ) -> None:
        self.api_key = api_key if api_key is not None else os.environ.get("ANTHROPIC_API_KEY", "")
        self.model = resolve_model("anthropic", model)

    def complete_json(
        self,
        system_prompt: str,
        user_prompt: str,
        *,
        timeout: float = 20.0,
        scenario: str = "default",
        role: str = "planner",
    ) -> LLMResponse:
        if not self.api_key:
            raise LLMError("ANTHROPIC_API_KEY is not configured", retryable=False)

        url = "https://api.anthropic.com/v1/messages"
        headers = {
            "x-api-key": self.api_key,
            "anthropic-version": "2023-06-01",
            "content-type": "application/json",
        }
        body = {
            "model": self.model,
            "max_tokens": 1024,
            "temperature": 0.0,
            "system": system_prompt,
            "messages": [{"role": "user", "content": user_prompt}],
        }
        try:
            resp = httpx.post(url, headers=headers, json=body, timeout=timeout)
        except httpx.TimeoutException as exc:
            raise LLMError(f"Anthropic timeout after {timeout}s", retryable=True) from exc
        except httpx.HTTPError as exc:
            raise LLMError(f"Anthropic HTTP error: {exc}", retryable=True) from exc

        if resp.status_code == 429 or resp.status_code >= 500:
            raise LLMError(f"Anthropic transient status {resp.status_code}", retryable=True)
        if resp.status_code >= 400:
            raise LLMError(f"Anthropic client error {resp.status_code}: {resp.text[:200]}", retryable=False)

        data = resp.json()
        text = data["content"][0]["text"]
        usage = data.get("usage", {})
        in_tok = int(usage.get("input_tokens", 0))
        out_tok = int(usage.get("output_tokens", 0))
        return LLMResponse(
            content=text,
            input_tokens=in_tok,
            output_tokens=out_tok,
            cost_usd=estimate_cost_usd(self.model, in_tok, out_tok),
            model=self.model,
            provider=self.provider,
        )


def call_with_retry(
    client: LLMClient,
    system_prompt: str,
    user_prompt: str,
    schema_cls: type[T],
    *,
    timeout: float = 20.0,
    backoff_seconds: float = 0.5,
    scenario: str = "default",
    role: str = "planner",
) -> tuple[T, LLMResponse]:
    """Call LLMClient with 20s timeout, validate with Pydantic, retry once on invalid JSON/timeout/429."""
    last_err: Exception | None = None
    for attempt in range(2):
        try:
            raw_resp = client.complete_json(
                system_prompt,
                user_prompt,
                timeout=timeout,
                scenario=scenario,
                role=role,
            )
            parsed = schema_cls.model_validate(json.loads(raw_resp.content))
            return parsed, raw_resp
        except (LLMError, json.JSONDecodeError, ValidationError, KeyError, IndexError) as exc:
            last_err = exc
            if isinstance(exc, LLMError) and not exc.retryable:
                break
            if attempt == 0 and backoff_seconds > 0:
                time.sleep(backoff_seconds)
    raise LLMError(f"LLM call failed after retry: {last_err}", retryable=False)


def get_llm_client(
    *,
    provider: str | None = None,
    mode: str | None = None,
    replay_dir: Path | None = None,
) -> LLMClient:
    """Select Gemini, Anthropic, or Replay LLMClient based on mode and env vars."""
    from noctua.llm.replay import ReplayLLMClient

    resolved_mode = (mode or os.environ.get("NOCTUA_MODE") or "sim").lower()
    if resolved_mode == "replay":
        return ReplayLLMClient(replay_dir or Path("traces/replay"))

    chosen = (
        provider
        or os.environ.get("NOCTUA_PROVIDER")
        or os.environ.get("LLM_PROVIDER")
        or DEFAULT_PROVIDER
    ).lower()
    if chosen == "anthropic":
        return AnthropicAdapter()
    return GeminiAdapter()
