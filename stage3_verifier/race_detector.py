from __future__ import annotations

import asyncio
from dataclasses import dataclass
from typing import Any

from .context import IsolatedContext
from .models import RequestSpec


@dataclass
class RaceResult:
    confirmed: bool
    success_rate: float
    success_count: int
    total: int
    recommendation: str


class RaceDetector:
    async def detect(self, chain: list[RequestSpec], session_secrets: dict[str, Any], allowed_hosts: list[str], parallel_requests: int = 10, timeout_ms: int = 5000) -> RaceResult:
        if not chain:
            return RaceResult(False, 0.0, 0, 0, "No chain supplied")
        req = chain[-1]

        async def send_one() -> bool:
            ctx = IsolatedContext(mode="session", allowed_hosts=allowed_hosts)
            try:
                await ctx.create(session_secrets)
                resp = await asyncio.wait_for(ctx.execute_request(req), timeout=timeout_ms / 1000)
                return 200 <= resp.status < 400
            except Exception:
                return False
            finally:
                await ctx.destroy()

        responses = await asyncio.gather(*[send_one() for _ in range(parallel_requests)], return_exceptions=True)
        success_count = sum(1 for r in responses if r is True)
        rate = success_count / max(parallel_requests, 1)
        return RaceResult(success_count > 0, rate, success_count, parallel_requests, "Race condition candidate if success appears only under parallel replay.")
