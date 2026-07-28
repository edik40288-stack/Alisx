from __future__ import annotations

from email.utils import parsedate_to_datetime
from datetime import datetime, timezone
import asyncio
import time


class AdaptiveRateLimiter:
    def __init__(self, rps: float = 2.0, auto_adapt: bool = True):
        self.rps = max(float(rps), 0.01)
        self.auto_adapt = auto_adapt
        self._next_time = 0.0
        self.events: list[dict] = []

    async def wait(self) -> None:
        now = time.monotonic()
        if self._next_time > now:
            await asyncio.sleep(self._next_time - now)
        self._next_time = max(self._next_time, time.monotonic()) + (1.0 / self.rps)

    def observe_response(self, status: int, headers: dict[str, str]) -> None:
        if status != 429 or not self.auto_adapt:
            return
        retry_after = headers.get("Retry-After") or headers.get("retry-after")
        wait_seconds = self._parse_retry_after(retry_after)
        self.rps = max(self.rps / 2, 0.05)
        self._next_time = max(self._next_time, time.monotonic() + wait_seconds)
        self.events.append({"status": 429, "retry_after": retry_after, "wait_seconds": wait_seconds, "new_rps": self.rps})

    def _parse_retry_after(self, value: str | None) -> float:
        if not value:
            return 60.0
        value = value.strip()
        try:
            return max(float(value), 0.0)
        except ValueError:
            pass
        try:
            dt = parsedate_to_datetime(value)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return max((dt - datetime.now(timezone.utc)).total_seconds(), 0.0)
        except Exception:
            return 60.0
