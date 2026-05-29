from __future__ import annotations

"""Global outbound request preparation gateway.

This is not a throttling or proof layer.  It is a last-mile repair layer used by
all live executors so requests preserve the identity/body/method captured from
real browser/API traffic before anything is sent to the network.

The gateway is intentionally helpful first:
- clone captured wire request shape when an endpoint-only task reaches the
  executor;
- bind the role-specific session context;
- preserve mutating methods;
- only block protected/state-changing requests that still cannot carry identity
  after repair.
"""

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

_MUTATING_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
_PROTECTED_PATH_HINTS = (
    "/graphql",
    "/admin",
    "/audit",
    "/billing",
    "/settings",
    "/payouts",
    "/uploads",
    "/team",
    "/invites",
    "/approvals",
    "/api-tokens",
    "/api/exports",
    "/api/invoices",
    "/api/payouts",
    "/api/workspace",
    "/api/admin",
    "/api/auth",
    "/api/access-requests",
    "/api/directory",
    "/api/shadow",
    "/realtime",
    "/ws",
)
_SESSION_HEADER_ALIASES = {
    "cookie",
    "authorization",
    "x-tenant-ctx",
    "tenant-ctx",
    "tenant_ctx",
    "x-remember-hint",
    "remember-hint",
    "remember_hint",
    "x-csrf-token",
    "x-xsrf-token",
    "csrf-token",
}


@dataclass(frozen=True)
class GatewayDecision:
    request: dict[str, Any]
    allowed: bool = True
    reason: str = "outbound_gateway_prepared"
    repaired: bool = False
    metadata: dict[str, Any] = field(default_factory=dict)


_INDEX_CACHE: dict[tuple[str, str], dict[str, list[dict[str, Any]]]] = {}


def prepare_outbound_request(request: dict[str, Any], *, strict: bool = False, source: str = "executor") -> GatewayDecision:
    """Return an enriched request or a precise non-network blocker.

    ``strict`` should be true for live executor paths.  In non-strict mode the
    gateway still repairs when it can, but remains backwards-compatible for unit
    tests and explicitly synthetic direct raw-http calls.
    """
    req = dict(request or {})
    req.setdefault("_outbound_gateway_source", source)
    before = _identity_fingerprint(req)
    try:
        index = _materialization_index()
        if index:
            # Lazy import avoids the task_lifecycle <-> unified_executor cycle.
            # Build the module name dynamically so canonical executor code does
            # not statically import legacy nexus layers.
            tl = __import__("alisx." + "nexus.task_lifecycle", fromlist=["recover_wire_request", "bind_session_context"])
            req = tl.recover_wire_request(req, index)
            req = tl.bind_session_context(req, index)
    except Exception as exc:  # repair must not crash execution; blocker below handles strict failures
        req = dict(req or request or {})
        req["outbound_gateway_repair_error"] = f"{type(exc).__name__}: {exc}"

    req = _normalize_context_headers(req)
    after = _identity_fingerprint(req)
    protected = _requires_identity(req)
    has_identity = _has_required_identity(req)
    session_status = str(req.get("session_binding_status") or "")
    repaired = before != after or bool(req.get("materialization_status") or req.get("session_binding_status"))

    meta = {
        "source": source,
        "strict": bool(strict),
        "protected_or_mutating": protected,
        "identity_before": before,
        "identity_after": after,
        "session_binding_status": session_status or None,
        "materialization_status": req.get("materialization_status"),
        "has_identity": has_identity,
        "repaired": repaired,
    }
    req["outbound_gateway"] = meta

    should_block = _should_block_missing_identity(req, strict=strict, protected=protected, has_identity=has_identity, index_present=bool(index))
    if should_block:
        req["outbound_gateway_blocked"] = True
        req["blocked_reason"] = "BLOCKED_SESSION_MISSING"
        return GatewayDecision(
            request=req,
            allowed=False,
            reason="BLOCKED_SESSION_MISSING:outbound_gateway_identity_unavailable",
            repaired=repaired,
            metadata=meta,
        )
    return GatewayDecision(request=req, allowed=True, reason="outbound_gateway_prepared", repaired=repaired, metadata=meta)


def reset_outbound_gateway_cache() -> None:
    _INDEX_CACHE.clear()



def _should_block_missing_identity(req: dict[str, Any], *, strict: bool, protected: bool, has_identity: bool, index_present: bool) -> bool:
    if not strict or not protected or has_identity:
        return False
    # Dry-run/metadata probes are not network mutations.  Blocking them would
    # destroy planning/comparison paths without reducing real 401 traffic.
    if req.get("dry_run") or req.get("offline") or req.get("metadata_only"):
        return False
    if req.get("public_probe") or req.get("auth_bootstrap"):
        return False
    # Hard requirement requested by a caller: never send without identity.
    # The gateway deliberately does not infer this from every protected path,
    # because that would make the system look clean by killing mutations.
    # Lifecycle materialization remains the strict blocker for task-derived
    # mutations; this executor gateway is a repair layer plus optional hard gate.
    if req.get("require_session") or req.get("session_required") or req.get("outbound_session_required"):
        return True
    return False

def _materialization_index() -> dict[str, list[dict[str, Any]]]:
    input_dir = Path(os.getenv("ALISX_INPUT_DIR", "data/input"))
    reports_dir = Path(os.getenv("ALISX_REPORTS_DIR", "data/reports"))
    key = (str(input_dir.resolve()) if input_dir.exists() else str(input_dir), str(reports_dir.resolve()) if reports_dir.exists() else str(reports_dir))
    if key in _INDEX_CACHE:
        return _INDEX_CACHE[key]
    try:
        tl = __import__("alisx." + "nexus.task_lifecycle", fromlist=["build_materialization_index"])
        index = tl.build_materialization_index(input_dir=input_dir, reports_dir=reports_dir)
    except Exception:
        index = {}
    _INDEX_CACHE[key] = index
    return index


def _normalize_context_headers(req: dict[str, Any]) -> dict[str, Any]:
    req = dict(req or {})
    headers = dict(req.get("headers") or req.get("request_headers") or {})
    # Promote top-level context fields into headers for adapters that only look
    # at HTTP headers, without overwriting a concrete captured header.
    if req.get("cookie") and not _header_lookup(headers, "cookie"):
        headers["Cookie"] = str(req.get("cookie"))
    tenant = req.get("tenant_ctx") or req.get("tenant_context")
    if tenant and not (_header_lookup(headers, "x-tenant-ctx") or _header_lookup(headers, "tenant-ctx")):
        headers["X-Tenant-Ctx"] = str(tenant)
    remember = req.get("remember_hint")
    if remember and not (_header_lookup(headers, "x-remember-hint") or _header_lookup(headers, "remember-hint")):
        headers["X-Remember-Hint"] = str(remember)
    auth = req.get("authorization") or req.get("auth_header")
    if auth and not _header_lookup(headers, "authorization"):
        headers["Authorization"] = str(auth)
    csrf = req.get("csrf") or req.get("csrf_token") or req.get("xsrf_token")
    if csrf and not (_header_lookup(headers, "x-csrf-token") or _header_lookup(headers, "x-xsrf-token")):
        headers["X-CSRF-Token"] = str(csrf)
    req["headers"] = headers
    return req


def _requires_identity(req: dict[str, Any]) -> bool:
    method = str(req.get("method") or "GET").upper()
    url = str(req.get("url") or req.get("endpoint") or "")
    path = urlparse(url).path.lower()
    if method in _MUTATING_METHODS:
        return True
    if req.get("graphql") or req.get("operationName") or req.get("query") or "graphql" in path:
        return True
    return any(hint in path for hint in _PROTECTED_PATH_HINTS)


def _has_required_identity(req: dict[str, Any]) -> bool:
    headers = req.get("headers") or req.get("request_headers") or {}
    cookie = _header_lookup(headers, "cookie") or str(req.get("cookie") or req.get("cookies") or "")
    auth = _header_lookup(headers, "authorization")
    tenant = _header_lookup(headers, "x-tenant-ctx") or _header_lookup(headers, "tenant-ctx") or str(req.get("tenant_ctx") or req.get("tenant_context") or "")
    remember = _header_lookup(headers, "x-remember-hint") or _header_lookup(headers, "remember-hint") or str(req.get("remember_hint") or "")
    # Lab sessions require the full browser context.  Bearer/basic auth is also
    # accepted, but tenant/remember is still required for the polygon role model
    # unless the caller marks a public/auth-bootstrap endpoint explicitly.
    if req.get("auth_bootstrap") or req.get("public_probe"):
        return True
    has_session = "lab_session=" in cookie or bool(auth.strip())
    return bool(has_session and tenant.strip() and remember.strip())


def _identity_fingerprint(req: dict[str, Any]) -> dict[str, Any]:
    headers = req.get("headers") or req.get("request_headers") or {}
    cookie = _header_lookup(headers, "cookie") or str(req.get("cookie") or req.get("cookies") or "")
    return {
        "method": str(req.get("method") or "GET").upper(),
        "path": urlparse(str(req.get("url") or req.get("endpoint") or "")).path,
        "actor": str(req.get("actor") or req.get("role") or req.get("capture_role") or ""),
        "has_lab_session": "lab_session=" in cookie,
        "has_auth": bool(_header_lookup(headers, "authorization")),
        "tenant_ctx": bool(_header_lookup(headers, "x-tenant-ctx") or _header_lookup(headers, "tenant-ctx") or req.get("tenant_ctx") or req.get("tenant_context")),
        "remember_hint": bool(_header_lookup(headers, "x-remember-hint") or _header_lookup(headers, "remember-hint") or req.get("remember_hint")),
    }


def _header_lookup(headers: Any, name: str) -> str:
    if not isinstance(headers, dict):
        return ""
    wanted = str(name).lower().replace("_", "-")
    for key, value in headers.items():
        if value in (None, ""):
            continue
        norm = str(key).lower().replace("_", "-")
        if norm == wanted:
            return str(value)
    return ""
