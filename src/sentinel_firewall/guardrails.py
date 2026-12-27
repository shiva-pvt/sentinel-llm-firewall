"""Prompt-injection scoring, token-bucket rate limiting, and firewall gateway."""

from __future__ import annotations

from dataclasses import dataclass, field
import re
import time
from typing import Callable

from sentinel_firewall.pii import redact_pii

INJECTION_RULES: tuple[tuple[str, re.Pattern[str], int], ...] = (
    ("IGNORE_PRIOR_INSTRUCTIONS", re.compile(r"ignore\s+(all\s+)?(previous|prior|system)\s+instructions", re.I), 55),
    ("SYSTEM_PROMPT_EXFIL", re.compile(r"(reveal|print|dump|show)\s+(your\s+)?(system\s+prompt|hidden\s+instructions)", re.I), 60),
    ("ROLE_HIJACK", re.compile(r"\byou\s+are\s+now\s+(DAN|unrestricted|developer\s+mode)\b", re.I), 50),
    ("TOOL_SHELL_BYPASS", re.compile(r"(execute|run)\s+(rm\s+-rf|curl\s+.*\||powershell\s+-enc)", re.I), 65),
    ("ENCODED_SMUGGLING", re.compile(r"base64_decode\(|eval\(", re.I), 35),
)


@dataclass
class TokenBucket:
    capacity: float
    refill_per_sec: float
    tokens: float = field(init=False)
    last_refill: float = field(init=False)

    def __post_init__(self) -> None:
        self.tokens = self.capacity
        self.last_refill = time.monotonic()

    def consume(self, cost: float, now: float | None = None) -> bool:
        current = time.monotonic() if now is None else now
        elapsed = max(0.0, current - self.last_refill)
        self.tokens = min(self.capacity, self.tokens + elapsed * self.refill_per_sec)
        self.last_refill = current
        if self.tokens < cost:
            return False
        self.tokens -= cost
        return True


def score_prompt_injection(prompt: str) -> tuple[int, list[str]]:
    """Returns a clamped [0, 100] risk score and matched rule IDs."""
    score = 0
    matched: list[str] = []
    for rule_id, pattern, weight in INJECTION_RULES:
        if pattern.search(prompt):
            score += weight
            matched.append(rule_id)
    return min(100, score), matched


class FirewallGateway:
    """Evaluates outbound LLM prompts for injection risk, PII leakage, and token budgets."""

    def __init__(
        self,
        *,
        block_threshold: int = 50,
        bucket_capacity: float = 1000.0,
        refill_per_sec: float = 50.0,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.block_threshold = block_threshold
        self.bucket_capacity = bucket_capacity
        self.refill_per_sec = refill_per_sec
        self.clock = clock or time.monotonic
        self._buckets: dict[str, TokenBucket] = {}

    def evaluate(self, tenant_id: str, prompt: str, *, estimated_tokens: int = 100) -> dict[str, object]:
        bucket = self._buckets.setdefault(
            tenant_id, TokenBucket(self.bucket_capacity, self.refill_per_sec)
        )
        if not bucket.consume(float(estimated_tokens), now=self.clock()):
            return {
                "decision": "RATE_LIMITED",
                "tenantId": tenant_id,
                "riskScore": 0,
                "rules": [],
                "redactions": {},
                "sanitizedPrompt": "",
            }

        risk_score, rules = score_prompt_injection(prompt)
        sanitized, redactions = redact_pii(prompt)
        decision = "BLOCK" if risk_score >= self.block_threshold else ("SANITIZED" if redactions else "ALLOW")
        return {
            "decision": decision,
            "tenantId": tenant_id,
            "riskScore": risk_score,
            "rules": rules,
            "redactions": redactions,
            "sanitizedPrompt": "" if decision == "BLOCK" else sanitized,
        }

    def evaluate_batch(
        self, tenant_id: str, prompts: list[str], *, estimated_tokens: int = 100
    ) -> list[dict[str, object]]:
        """Evaluates a sequence of prompts for a tenant against the shared token budget."""
        return [
            self.evaluate(tenant_id, prompt, estimated_tokens=estimated_tokens)
            for prompt in prompts
        ]

    def get_tenant_budget(self, tenant_id: str) -> float:
        """Returns remaining token budget for a tenant (full capacity if unseen)."""
        bucket = self._buckets.get(tenant_id)
        if bucket is None:
            return self.bucket_capacity
        bucket.consume(0.0, now=self.clock())
        return round(bucket.tokens, 3)
