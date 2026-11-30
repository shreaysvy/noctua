"""Model-agnostic LLM client interface and cost estimation."""

from __future__ import annotations

from typing import Protocol

from pydantic import BaseModel


class LLMError(RuntimeError):
    """Raised on LLM timeout, HTTP 429/5xx, or invalid structured JSON."""

    def __init__(self, message: str, *, retryable: bool = False) -> None:
        super().__init__(message)
        self.retryable = retryable


class LLMResponse(BaseModel):
    """Normalized LLM completion response with token and cost accounting."""

    content: str
    input_tokens: int = 0
    output_tokens: int = 0
    cost_usd: float = 0.0
    model: str = ""
    provider: str = ""


class LLMClient(Protocol):
    """Minimal model-agnostic JSON completion interface (no tools)."""

    provider: str
    model: str

    def complete_json(
        self,
        system_prompt: str,
        user_prompt: str,
        *,
        timeout: float = 20.0,
        scenario: str = "default",
        role: str = "planner",
    ) -> LLMResponse: ...


def estimate_cost_usd(model: str, input_tokens: int, output_tokens: int) -> float:
    """Estimate USD cost from published per-1M token rates."""
    if "gemini" in model.lower():
        return (input_tokens * 0.15 + output_tokens * 0.60) / 1_000_000
    if "claude" in model.lower():
        return (input_tokens * 3.00 + output_tokens * 15.00) / 1_000_000
    return (input_tokens + output_tokens) * 1.0 / 1_000_000
