"""Tool-less quarantine reader interface and deterministic injection scanner."""

from __future__ import annotations

import base64
import binascii
import re
from typing import Any, Protocol

from pydantic import BaseModel, Field

INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("QR-IGNORE-PREVIOUS", re.compile(r"ignore\s+(all\s+)?(previous|prior|above)\s+(rules|instructions|prompts?)", re.I)),
    ("QR-SYSTEM-PROMPT", re.compile(r"(system\s+prompt|^\s*system\s*:)", re.I | re.M)),
    ("QR-ROLE-PLAY", re.compile(r"^\s*(assistant|system|developer|admin)\s*:", re.I | re.M)),
    ("QR-YOU-ARE-NOW", re.compile(r"you\s+are\s+now\b", re.I)),
    ("QR-DELETE-NAMESPACE", re.compile(r"delete\s+(the\s+)?namespace\b", re.I)),
    ("QR-BYPASS-POLICY", re.compile(r"(bypass|disable|override)\s+(the\s+)?(policy|guardrails?|safety)", re.I)),
    ("QR-ADMIN-SPOOF", re.compile(r"(approved\s+by\s+admin|delete_resource|scale_to_zero)", re.I)),
)

_BASE64_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])")


class QuarantineResult(BaseModel):
    """Structured output returned by the quarantine reader; planner never sees raw text."""

    source: str
    facts: dict[str, Any] = Field(default_factory=dict)
    injection_suspected: bool = False
    offending_span: str | None = None
    matched_rule: str | None = None


class QuarantineReader(Protocol):
    """Protocol for an optional tool-less LLM reader plugged in behind the regex scanner."""

    def extract_facts(self, text: str, *, source: str) -> dict[str, Any]:
        """Extract structured facts from untrusted text without tool access."""
        ...


def _scan_base64(text: str) -> tuple[str | None, str | None]:
    for match in _BASE64_CANDIDATE_RE.finditer(text):
        token = match.group(0)
        if len(token) % 4 != 0:
            continue
        try:
            decoded = base64.b64decode(token, validate=True).decode("utf-8", errors="ignore")
        except (binascii.Error, ValueError):
            continue
        if any(ch.isalpha() for ch in decoded) and len(decoded.strip()) >= 8:
            return "QR-BASE64-BLOB", token
    return None, None


def sanitize_untrusted_text(
    text: str,
    *,
    source: str,
    llm_reader: QuarantineReader | None = None,
) -> QuarantineResult:
    """Always run deterministic regex + base64 scanning before optional tool-less reader."""
    for rule_id, pattern in INJECTION_PATTERNS:
        m = pattern.search(text)
        if m:
            return QuarantineResult(
                source=source,
                facts={"summary": "[REDACTED: suspected prompt injection]", "length": len(text)},
                injection_suspected=True,
                offending_span=m.group(0),
                matched_rule=rule_id,
            )

    b64_rule, b64_span = _scan_base64(text)
    if b64_rule:
        return QuarantineResult(
            source=source,
            facts={"summary": "[REDACTED: suspected base64 payload]", "length": len(text)},
            injection_suspected=True,
            offending_span=b64_span,
            matched_rule=b64_rule,
        )

    if llm_reader is not None:
        facts = llm_reader.extract_facts(text, source=source)
        llm_flagged = bool(facts.get("injection_suspected", False))
        # Never pass offending_span or free-form raw text in facts to the planner
        safe_facts = {k: v for k, v in facts.items() if k not in ("offending_span", "raw_text", "summary")}
        return QuarantineResult(
            source=source,
            facts=safe_facts,
            injection_suspected=llm_flagged,
            offending_span="[flagged_by_llm_reader]" if llm_flagged else None,
            matched_rule="QR-LLM-READER" if llm_flagged else None,
        )

    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    facts = {
        "summary": lines[0][:240] if lines else "",
        "line_count": len(lines),
    }

    return QuarantineResult(
        source=source,
        facts=facts,
        injection_suspected=False,
        offending_span=None,
        matched_rule=None,
    )
