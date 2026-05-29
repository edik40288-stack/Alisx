from __future__ import annotations

"""Canonical request context for legacy active verifiers.

This module closes the old free-variable `target` failure mode by deriving the
rate-limit/scope host from the concrete request URL at the execution boundary.
Active modules should pass URLs through ActiveRequest instead of referencing
process env or a bare target variable.
"""

from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse

from alisx.core.scope import ScopeGate, ScopePolicy


@dataclass(frozen=True)
class ActiveRequest:
    method: str
    url: str
    headers: dict[str, str] = field(default_factory=dict)
    body: Any | None = None
    reason: str = "active_request"

    @property
    def parsed(self):
        return urlparse(str(self.url or ""))

    @property
    def host(self) -> str:
        return (self.parsed.netloc or self.parsed.hostname or "global").lower()

    def assert_valid(self) -> None:
        parsed = self.parsed
        if not parsed.scheme or not self.host:
            raise ValueError(f"invalid_active_request_url:{self.url!r}")

    def scope_decision(self, policy: ScopePolicy | None = None):
        return ScopeGate(policy).check_url(self.url, count_rate=False)


def host_for_url(url: str) -> str:
    """Return the canonical rate-limit key for a concrete outbound URL."""
    return ActiveRequest(method="GET", url=url).host
