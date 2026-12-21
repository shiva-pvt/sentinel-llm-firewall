"""Deterministic PII detection and redaction with Luhn card validation."""

from __future__ import annotations

import re

EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
API_KEY_RE = re.compile(r"\b(?:sk-[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,}|AIza[0-9A-Za-z_-]{20,})\b")
JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
BEARER_RE = re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{16,}\b")
CARD_CANDIDATE_RE = re.compile(r"\b(?:\d[ -]*?){13,19}\b")


def passes_luhn(digits: str) -> bool:
    """Validates candidate card number digits using the Luhn checksum."""
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    total = 0
    for idx, ch in enumerate(reversed(digits)):
        num = int(ch)
        if idx % 2 == 1:
            num *= 2
            if num > 9:
                num -= 9
        total += num
    return total % 10 == 0


def redact_pii(text: str) -> tuple[str, dict[str, int]]:
    """Redacts sensitive PII and credentials, returning (sanitized_text, counts)."""
    counts: dict[str, int] = {}

    def _sub(pattern: re.Pattern[str], label: str, current: str) -> str:
        hits = 0

        def _replace(_match: re.Match[str]) -> str:
            nonlocal hits
            hits += 1
            return f"[REDACTED_{label}]"

        updated = pattern.sub(_replace, current)
        if hits:
            counts[label] = counts.get(label, 0) + hits
        return updated

    sanitized = _sub(JWT_RE, "JWT", text)
    sanitized = _sub(BEARER_RE, "BEARER", sanitized)
    sanitized = _sub(API_KEY_RE, "API_KEY", sanitized)
    sanitized = _sub(SSN_RE, "SSN", sanitized)
    sanitized = _sub(EMAIL_RE, "EMAIL", sanitized)

    card_hits = 0

    def _replace_card(match: re.Match[str]) -> str:
        nonlocal card_hits
        digits = re.sub(r"\D", "", match.group(0))
        if passes_luhn(digits):
            card_hits += 1
            return "[REDACTED_CARD]"
        return match.group(0)

    sanitized = CARD_CANDIDATE_RE.sub(_replace_card, sanitized)
    if card_hits:
        counts["CARD"] = card_hits

    return sanitized, counts
