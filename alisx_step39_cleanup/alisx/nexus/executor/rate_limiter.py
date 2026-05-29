from __future__ import annotations

import time
from dataclasses import dataclass, field


@dataclass
class RateLimiter:
    min_interval_seconds: float = 0.25
    _last_by_host: dict[str, float] = field(default_factory=dict)

    def wait_for(self, host: str) -> float:
        now = time.time()
        last = self._last_by_host.get(host, 0.0)
        wait = max(0.0, self.min_interval_seconds - (now - last))
        if wait:
            time.sleep(wait)
        self._last_by_host[host] = time.time()
        return wait
