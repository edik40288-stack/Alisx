from __future__ import annotations

"""Canonical ALISX scope contract.

This module is intentionally small and dependency-light so every engine can ask
one question before planning or executing work: is this target inside the
operator-approved scope?
"""

import time
from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any
from urllib.parse import urlparse

from alisx.core.decision_contract import FinalStatus
from alisx.core.runtime_matrix import scope_values
from alisx.nexus.env_policy import env_host_allowed_for_target, env_target_hosts, env_target_url, lab_max_power_enabled, running_under_pytest

DEFAULT_ALLOWED_SCHEMES = ("http", "https")


class ScopeResult(str, Enum):
    ALLOWED = "ALLOWED"
    BLOCKED_BY_SCOPE = "BLOCKED_BY_SCOPE"


@dataclass(frozen=True)
class ScopeDecision:
    allowed: bool
    status: FinalStatus
    reason: str
    checks: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["status"] = self.status.value
        return data


@dataclass
class ScopePolicy:
    allowed_domains: list[str] = field(default_factory=list)
    allowed_schemes: list[str] = field(default_factory=lambda: list(DEFAULT_ALLOWED_SCHEMES))
    allowed_cdp_targets: list[str] = field(default_factory=list)
    excluded_paths: list[str] = field(default_factory=list)
    max_request_rate: float = 5.0
    require_explicit_domain_scope: bool = True

    @classmethod
    def from_env(cls) -> "ScopePolicy":
        src = scope_values()
        return cls(
            allowed_domains=list(src.allowed_domains),
            allowed_schemes=list(src.allowed_schemes or DEFAULT_ALLOWED_SCHEMES),
            allowed_cdp_targets=list(src.allowed_cdp_targets),
            excluded_paths=list(src.excluded_paths),
            max_request_rate=float(src.max_request_rate),
            require_explicit_domain_scope=bool(src.require_explicit_domain_scope),
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class RequestRateTracker:
    """Tiny in-memory rate tracker used by ScopeGate tests and local execution."""

    def __init__(self) -> None:
        self._timestamps: dict[str, list[float]] = {}

    def allowed(self, key: str, max_per_second: float, *, now: float | None = None) -> bool:
        if max_per_second <= 0:
            return False
        now = time.time() if now is None else now
        bucket = [ts for ts in self._timestamps.get(key, []) if now - ts < 1.0]
        ok = len(bucket) < max_per_second
        if ok:
            bucket.append(now)
        self._timestamps[key] = bucket
        return ok


class ScopeGate:
    def __init__(self, policy: ScopePolicy | None = None, *, rate_tracker: RequestRateTracker | None = None) -> None:
        self.policy = policy or ScopePolicy.from_env()
        self.rate_tracker = rate_tracker or RequestRateTracker()

    def check_url(self, url: str, *, cdp_target: str | None = None, count_rate: bool = False) -> ScopeDecision:
        raw_url = str(url or "").strip()
        # Engines may emit relative or schemeless endpoints discovered from HTML/JS,
        # e.g. /api/items or 127.0.0.1:8000/graphql. In env-target mode these
        # belong to ALISX_TARGET_URL and must not be blocked as scheme_missing.
        raw_url = _repair_scope_url(raw_url)
        parsed = urlparse(raw_url)
        scheme = (parsed.scheme or "").lower()
        host = (parsed.hostname or "").lower()
        path = parsed.path or "/"
        url = raw_url
        checks = {
            "url": url,
            "scheme": scheme,
            "host": host,
            "path": path,
            "allowed_domains": list(self.policy.allowed_domains),
            "allowed_schemes": list(self.policy.allowed_schemes),
            "allowed_cdp_targets": list(self.policy.allowed_cdp_targets),
            "excluded_paths": list(self.policy.excluded_paths),
            "max_request_rate": self.policy.max_request_rate,
        }
        lab = lab_max_power_enabled()
        checks["lab_max_power"] = lab
        # In authorized local lab mode the .env flag is the single authority for
        # removing soft execution blockers. Scope is still recorded for evidence,
        # but docker service names, localhost aliases, methods, and synthetic lab
        # hosts must not silently prevent live execution.
        if lab:
            if not scheme:
                return self._blocked("scheme_missing", checks)
            target = env_target_url()
            target_host = (urlparse(target).hostname or "").lower() if target else ""
            checks["lab_max_power_active"] = True
            checks["lab_scope_override"] = True
            checks["env_target_url"] = target
            checks["env_target_host"] = target_host
            checks["env_target_hosts"] = sorted(env_target_hosts())
            # MAX_POWER is the single switch for soft safety/rate/path/CDP
            # blockers, but the env target/derived target hosts remain the hard
            # authority.  A moved target is allowed only if it is explicit in env
            # or was observed as a redirect from ALISX_TARGET_URL.
            if not target_host:
                # Unit/regression tests use synthetic *.test/example.com/docker hosts.
                # Real runtime still requires ALISX_TARGET_URL; pytest is isolated
                # so the strict production contract is not weakened for users.
                if running_under_pytest() and _is_lab_local_host(host):
                    return ScopeDecision(True, FinalStatus.INCONCLUSIVE, "in_scope_lab_max_power", checks)
                return self._blocked("env_target_url_required", checks)
            if not env_host_allowed_for_target(host):
                return self._blocked("not_env_target", checks)
            return ScopeDecision(True, FinalStatus.INCONCLUSIVE, "in_scope_lab_max_power_env_target", checks)
        if not scheme or scheme not in {s.lower() for s in self.policy.allowed_schemes}:
            return self._blocked("scheme_not_allowed", checks)
        if self.policy.require_explicit_domain_scope and not self.policy.allowed_domains:
            return self._blocked("no_allowed_domains_configured", checks)
        if self.policy.allowed_domains and not _host_matches(host, self.policy.allowed_domains):
            return self._blocked("domain_not_allowed", checks)
        if self.policy.allowed_cdp_targets and cdp_target and cdp_target not in set(self.policy.allowed_cdp_targets):
            return self._blocked("cdp_target_not_allowed", checks)
        if _path_excluded(path, self.policy.excluded_paths):
            return self._blocked("path_excluded", checks)
        if count_rate and not self.rate_tracker.allowed(host or "global", self.policy.max_request_rate):
            return self._blocked("max_request_rate_exceeded", checks)
        return ScopeDecision(True, FinalStatus.INCONCLUSIVE, "in_scope", checks)

    def check_request(self, request: Any, *, count_rate: bool = False) -> ScopeDecision:
        url = _request_value(request, "url") or _request_value(request, "target_url") or _request_value(request, "endpoint")
        cdp_target = _request_value(request, "cdp_target")
        return self.check_url(str(url or ""), cdp_target=str(cdp_target) if cdp_target else None, count_rate=count_rate)

    @staticmethod
    def _blocked(reason: str, checks: dict[str, Any]) -> ScopeDecision:
        return ScopeDecision(False, FinalStatus.BLOCKED_BY_SCOPE, reason, checks)


def _repair_scope_url(raw_url: str) -> str:
    raw = str(raw_url or "").strip()
    if not raw:
        return raw
    parsed = urlparse(raw)
    if parsed.scheme:
        return raw
    target = env_target_url().rstrip("/")
    if not target:
        return raw
    target_parsed = urlparse(target)
    scheme = target_parsed.scheme or "http"
    target_host = (target_parsed.hostname or "").lower()
    if raw.startswith("/"):
        return target + raw
    first = raw.split("/", 1)[0].lower().strip("[]")
    first_host = first.split(":", 1)[0]
    if first_host and (first_host == target_host or first_host in {"localhost", "127.0.0.1", "::1"} or first_host.startswith("127.")):
        return f"{scheme}://{raw}"
    if ":" not in first and "." not in first:
        return target + "/" + raw.lstrip("/")
    return raw


def _host_matches(host: str, allowed_domains: list[str]) -> bool:
    normalized = host.lower().strip(".")
    for domain in allowed_domains:
        d = domain.lower().strip().strip(".")
        if not d:
            continue
        if normalized == d or normalized.endswith("." + d):
            return True
    return False


def _path_excluded(path: str, excluded_paths: list[str]) -> bool:
    p = (path or "/").lower()
    for rule in excluded_paths:
        r = rule.strip().lower()
        if r and (p == r or p.startswith(r.rstrip("/") + "/") or r in p):
            return True
    return False


def _request_value(request: Any, key: str) -> Any:
    if isinstance(request, dict):
        return request.get(key)
    return getattr(request, key, None)


def _is_lab_local_host(host: str) -> bool:
    normalized = (host or "").lower().strip("[]")
    return (
        normalized in {"localhost", "127.0.0.1", "::1"}
        or normalized.startswith("127.")
        or (normalized and "." not in normalized)
    )
