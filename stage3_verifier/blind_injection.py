from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .context import IsolatedContext
from .models import RequestSpec


@dataclass
class TimeBasedResult:
    confirmed: bool
    delay_seconds: float
    true_duration_ms: float
    false_duration_ms: float


class BlindInjectionDetector:
    async def detect_time_based(self, req_true: RequestSpec, req_false: RequestSpec, session_secrets: dict[str, Any], allowed_hosts: list[str], wait_seconds: int = 5) -> TimeBasedResult:
        ctx = IsolatedContext(mode="session", allowed_hosts=allowed_hosts)
        await ctx.create(session_secrets)
        try:
            r_false = await ctx.execute_request(req_false)
            r_true = await ctx.execute_request(req_true)
        finally:
            await ctx.destroy()
        diff = (r_true.duration_ms - r_false.duration_ms) / 1000
        return TimeBasedResult(diff >= wait_seconds - 1, diff, r_true.duration_ms, r_false.duration_ms)
