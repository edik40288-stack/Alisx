from __future__ import annotations

"""Global outbound pacing for authorized live target runs.

This is not a security/proof layer. It is a small process-wide throttle used by
capture, replay and executor adapters so ALISX behaves like a careful operator
instead of flooding a target. LAB_MAX_POWER increases authorization/coverage,
but it must not bypass pacing. The default is intentionally conservative:
roughly one request every 1.3 seconds per host, plus jitter.
"""

import os
import random
import threading
import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse


def _float_env(name: str, default: float) -> float:
    try:
        return float(os.getenv(name, str(default)))
    except Exception:
        return default


def _bool_env(name: str, default: bool = True) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


@dataclass
class HostRateLimiter:
    rps: float = field(default_factory=lambda: max(0.05, _float_env("ALISX_MAX_RPS", _float_env("ALISX_REQUESTS_PER_SECOND", 0.75))))
    jitter_ms: int = field(default_factory=lambda: int(_float_env("ALISX_RATE_JITTER_MS", 650)))
    _lock: threading.Lock = field(default_factory=threading.Lock)
    _next_allowed: dict[str, float] = field(default_factory=dict)

    @property
    def interval(self) -> float:
        return max(0.0, 1.0 / max(self.rps, 0.05))

    def wait(self, url_or_host: str, *, reason: str = "outbound") -> float:
        # LAB_MAX_POWER may lift soft proof/scope guards for an authorized lab,
        # but it must never turn the runner into a millisecond-rate bot.
        # Unit tests are exempt unless they explicitly enable pacing; real CLI
        # runs are not affected by this pytest-only shortcut.
        try:
            from alisx.core.env_policy import running_under_pytest
            if running_under_pytest() and not _bool_env("ALISX_TEST_ENABLE_PACING", False):
                return 0.0
        except Exception:
            pass
        if not _bool_env("ALISX_GLOBAL_THROTTLE", True):
            return 0.0
        host = _host_key(url_or_host)
        now = time.monotonic()
        with self._lock:
            allowed_at = self._next_allowed.get(host, now)
            sleep_s = max(0.0, allowed_at - now)
            jitter = random.uniform(0, max(0, self.jitter_ms) / 1000.0)
            scheduled_from = max(now, allowed_at)
            self._next_allowed[host] = scheduled_from + self.interval + jitter
        if sleep_s > 0:
            time.sleep(sleep_s)
        return sleep_s

    def backoff_after_status(self, url_or_host: str, status_code: int | None, headers: dict[str, Any] | None = None) -> float:
        # 429 backoff is respected even in LAB_MAX_POWER. Authorization is not a
        # reason to ignore server-side pressure signals.
        if status_code != 429:
            return 0.0
        try:
            from alisx.core.env_policy import running_under_pytest
            if running_under_pytest() and not _bool_env("ALISX_TEST_ENABLE_PACING", False):
                return 0.0
        except Exception:
            pass
        headers = headers or {}
        retry_after = headers.get("Retry-After") or headers.get("retry-after")
        delay = _float_env("ALISX_429_BACKOFF_SEC", 3.0)
        if retry_after:
            try:
                delay = max(delay, float(str(retry_after).strip()))
            except Exception:
                pass
        delay = min(delay, _float_env("ALISX_429_BACKOFF_MAX_SEC", 30.0))
        host = _host_key(url_or_host)
        with self._lock:
            self._next_allowed[host] = max(self._next_allowed.get(host, time.monotonic()), time.monotonic() + delay)
        return delay


def _host_key(url_or_host: str) -> str:
    raw = str(url_or_host or "global")
    parsed = urlparse(raw)
    if parsed.netloc:
        return parsed.netloc.lower()
    return raw.lower() or "global"


GLOBAL_RATE_LIMITER = HostRateLimiter()


def reset_rate_limiter() -> None:
    """Reset process-wide pacing state; intended for tests and fresh CLI runs."""
    with GLOBAL_RATE_LIMITER._lock:
        GLOBAL_RATE_LIMITER._next_allowed.clear()


def wait_for_slot(url_or_host: str, *, reason: str = "outbound") -> float:
    return GLOBAL_RATE_LIMITER.wait(url_or_host, reason=reason)


def backoff_after_response(url_or_host: str | int | None, status_code: int | None = None, headers: dict[str, Any] | None = None) -> float:
    """Apply 429 backoff.

    Backward-compatible with older modules that called
    ``backoff_after_response(status_code)``. Newer callers should pass
    ``(url_or_host, status_code, headers)`` for host-specific pacing.
    """
    if status_code is None and isinstance(url_or_host, int):
        status_code = url_or_host
        url_or_host = "global"
    return GLOBAL_RATE_LIMITER.backoff_after_status(str(url_or_host or "global"), status_code, headers)
