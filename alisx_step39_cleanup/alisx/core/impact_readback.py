from __future__ import annotations

"""Impact/readback helpers for hands-backed proof completion.

This module is intentionally small and executor-agnostic.  It receives a live
mutation/read request envelope plus the executor result, derives concrete
readback probes, executes them through the same UnifiedExecutor, and returns a
single impact summary.  Decision code can then require readback instead of
accepting semantic receipts as final proof.
"""

import hashlib
import json
import re
from typing import Any
from urllib.parse import urlparse, urlunparse

_STATEFUL_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
_ID_RE = re.compile(r"(?:^|/)(\d+|[0-9a-fA-F]{8,})(?:/|$)")


def complete_impact_readback(envelope: dict[str, Any], execution: dict[str, Any], executor: Any) -> dict[str, Any]:
    """Execute readback probes after a live operation and assess impact.

    Returns a deterministic structure with these key booleans:
    - readback_attempted
    - readback_verified
    - state_changed
    - attacker_foreign_visible
    - victim_readback_observed
    - websocket_event_observed
    """
    if not _executed_live(execution):
        return {"readback_attempted": False, "readback_verified": False, "reason": "initial_execution_not_live"}

    if _is_mutating_operation(envelope) and not _initial_mutation_succeeded(execution):
        return {
            "readback_attempted": False,
            "readback_verified": False,
            "state_changed": False,
            "reason": "mutation_failed_readback_not_eligible",
            "initial_status_code": _status_code(_adapter(execution)),
        }

    probes = build_readback_probes(envelope, execution)
    if not probes:
        return {"readback_attempted": False, "readback_verified": False, "reason": "no_concrete_readback_probe"}

    results: list[dict[str, Any]] = []
    for idx, probe in enumerate(probes[:4]):
        try:
            result = executor.execute({"candidate_id": f"readback_{idx}_{_short_id(probe)}", "request": probe, "engine": "impact_readback"}, engine="impact_readback", mode="auto")
            results.append(result.to_dict() if hasattr(result, "to_dict") else dict(result or {}))
        except Exception as exc:
            results.append({"status": "ERROR", "reason": "readback_executor_error", "errors": [f"{type(exc).__name__}: {exc}"], "request": probe})

    return assess_readback(envelope, execution, results, probes)


def build_readback_probes(envelope: dict[str, Any], execution: dict[str, Any]) -> list[dict[str, Any]]:
    env = dict(envelope or {})
    url = str(env.get("url") or env.get("endpoint") or "")
    method = str(env.get("method") or "GET").upper()
    probes: list[dict[str, Any]] = []

    if url.startswith(("ws://", "wss://")) or env.get("websocket"):
        # WS readback is not a GET; it is a subscription/receive operation.  The
        # UnifiedExecutor exposes this as websocket metadata/live adapter result.
        p = _base_probe(env)
        p.update({"method": "WEBSOCKET", "url": url, "websocket": True, "readback_kind": "websocket_subscribe_receive", "expect_event": True})
        return [p]

    # Direct GET readback for reads and for many state-changing endpoints whose
    # own URL returns current state after mutation.
    if url.startswith(("http://", "https://")):
        probes.append({**_base_probe(env), "method": "GET", "url": _strip_query_if_stateful(url, method), "readback_kind": "same_resource"})

    ids = _ids_from_url_and_execution(url, env, execution)
    parsed = urlparse(url)
    base = f"{parsed.scheme}://{parsed.netloc}"
    path = parsed.path

    # Bug-lab specific but generic-enough business flows.
    if "/api/invoices" in path:
        for oid in ids[:3]:
            probes.append({**_base_probe(env), "method": "GET", "url": f"{base}/api/invoices/{oid}/debug-preview", "readback_kind": "invoice_debug_state"})
        probes.append({**_base_probe(env), "method": "GET", "url": f"{base}/billing", "readback_kind": "invoice_ui_state"})
    if "/api/exports" in path:
        for oid in ids[:3]:
            probes.append({**_base_probe(env), "method": "GET", "url": f"{base}/api/exports/{oid}/preview", "readback_kind": "export_preview_state"})
        probes.append({**_base_probe(env), "method": "GET", "url": f"{base}/billing", "readback_kind": "export_ui_state"})
    if "/api/payouts" in path or "/m/api/payouts" in path:
        for oid in ids[:3]:
            probes.append({**_base_probe(env), "method": "GET", "url": f"{base}/payouts", "readback_kind": "payout_ui_state", "object_hint": oid})
    if "/api/workspace/switch" in path or "/api/invite/preview" in path or "/api/shadow/tenant-settings" in path:
        probes.append({**_base_probe(env), "method": "GET", "url": f"{base}/api/shadow/tenant-settings", "readback_kind": "tenant_shadow_state"})
        probes.append({**_base_probe(env), "method": "GET", "url": f"{base}/invites", "readback_kind": "tenant_invites_state"})
    if "/api/admin/promote" in path or "/api/preferences/notifications" in path or "/api/tasks/delegate" in path:
        probes.append({**_base_probe(env), "method": "GET", "url": f"{base}/admin", "readback_kind": "role_admin_state"})
        probes.append({**_base_probe(env), "method": "GET", "url": f"{base}/team", "readback_kind": "role_team_state"})
    if "/api/auth/" in path:
        probes.append({**_base_probe(env), "method": "GET", "url": f"{base}/settings", "readback_kind": "auth_settings_state"})
    if "/graphql" in path:
        # Repeat the same operation as readback if query body exists.
        gql = env.get("graphql") or env.get("json") or env.get("body")
        if gql not in (None, "", {}, []):
            probes.append({**_base_probe(env), "method": "POST", "url": url, "body": gql, "graphql": gql if isinstance(gql, dict) else None, "readback_kind": "graphql_repeat_readback"})

    # De-duplicate by method/url/body shape.
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for p in probes:
        if not str(p.get("url") or "").startswith(("http://", "https://", "ws://", "wss://")):
            continue
        key = _short_id({"m": p.get("method"), "u": p.get("url"), "b": p.get("body") or p.get("graphql")})
        if key not in seen:
            seen.add(key); out.append(p)
    return out


def assess_readback(envelope: dict[str, Any], execution: dict[str, Any], results: list[dict[str, Any]], probes: list[dict[str, Any]]) -> dict[str, Any]:
    initial = _adapter(execution)
    initial_status = _status_code(initial)
    initial_body = str(initial.get("body_sample") or "")
    initial_hash = str(initial.get("body_sha256") or _hash(initial_body))

    live_results = [r for r in results if _executed_live(r)]
    status_codes = [_status_code(_adapter(r)) for r in results]
    bodies = [str(_adapter(r).get("body_sample") or "") for r in results]
    hashes = [str(_adapter(r).get("body_sha256") or _hash(b)) for r, b in zip(results, bodies)]
    state_changed = any(h and h != initial_hash for h in hashes if initial_hash)
    success_status = any((code is not None and 200 <= int(code) < 400) for code in status_codes)

    blob = json.dumps({"envelope": envelope, "execution": execution, "results": results}, default=str).lower()
    owner = str(envelope.get("owner") or envelope.get("object_owner") or "").lower()
    role = str(envelope.get("role") or envelope.get("actor") or "").lower()
    foreign = any(x in blob for x in ("victim", "foreign", "cross_tenant", "cross-tenant", "expected_deny", "unauthorized"))
    attacker_foreign_visible = bool(success_status and foreign and (not owner or not role or owner != role))
    websocket_event_observed = any("websocket" in str(p.get("readback_kind") or "") and _executed_live(r) for p, r in zip(probes, results))

    if _is_mutating_operation(envelope):
        mutation_success = _initial_mutation_succeeded(execution)
        readback_verified = bool(mutation_success and live_results and success_status and (state_changed or attacker_foreign_visible or websocket_event_observed))
        if not mutation_success:
            reason = "mutation_failed_readback_not_eligible"
        elif not (state_changed or attacker_foreign_visible or websocket_event_observed):
            reason = "readback_executed_no_state_delta"
        elif not success_status:
            reason = "readback_executed_no_success_status"
        else:
            reason = "impact_readback_verified"
    else:
        readback_verified = bool(live_results and (success_status or state_changed or attacker_foreign_visible or websocket_event_observed))
        reason = "impact_readback_verified" if readback_verified else "readback_executed_no_impact_delta"
    return {
        "readback_attempted": True,
        "readback_verified": readback_verified,
        "state_changed": bool(state_changed),
        "attacker_foreign_visible": attacker_foreign_visible,
        "victim_readback_observed": any(str((r.get("output") or {}).get("request", {}).get("role") or "").lower() == "victim" for r in results),
        "websocket_event_observed": bool(websocket_event_observed),
        "initial_status_code": initial_status,
        "readback_status_codes": status_codes,
        "readback_count": len(results),
        "live_readback_count": len(live_results),
        "probes": probes,
        "results": results,
        "reason": reason,
    }


def _is_mutating_operation(envelope: dict[str, Any]) -> bool:
    method = str((envelope or {}).get("method") or "GET").upper()
    if method not in _STATEFUL_METHODS:
        return False
    if str((envelope or {}).get("url") or (envelope or {}).get("endpoint") or "").lower().endswith("/graphql"):
        body = (envelope or {}).get("graphql") or (envelope or {}).get("json") or (envelope or {}).get("body") or {}
        query = ""
        if isinstance(body, dict):
            query = str(body.get("query") or "").lstrip().lower()
        elif isinstance(body, str):
            query = body.lstrip().lower()
        # GraphQL queries are read operations even though the transport method is POST.
        if query.startswith("query") or ("mutation" not in query and "subscription" not in query):
            return False
    return True


def _initial_mutation_succeeded(execution: dict[str, Any]) -> bool:
    code = _status_code(_adapter(execution))
    return bool(code is not None and 200 <= int(code) < 400)


def _base_probe(env: dict[str, Any]) -> dict[str, Any]:
    p = {k: v for k, v in dict(env or {}).items() if k not in {"body", "json", "data", "graphql"}}
    p["headers"] = dict((env or {}).get("headers") or {})
    p["role"] = env.get("role") or env.get("actor") or "attacker"
    p["dry_run"] = False
    p["offline"] = False
    p["purpose"] = "impact_readback"
    return p


def _strip_query_if_stateful(url: str, method: str) -> str:
    if method in _STATEFUL_METHODS:
        parsed = urlparse(url)
        return urlunparse((parsed.scheme, parsed.netloc, parsed.path, "", "", ""))
    return url


def _ids_from_url_and_execution(url: str, env: dict[str, Any], execution: dict[str, Any]) -> list[str]:
    blob = " ".join([url, json.dumps(env, default=str), json.dumps(execution, default=str)])
    ids = []
    for m in _ID_RE.finditer(blob):
        val = m.group(1)
        if val not in ids:
            ids.append(val)
    for obj in env.get("object_ids") or []:
        val = str(obj.get("value") if isinstance(obj, dict) else obj)
        if val and val not in ids:
            ids.append(val)
    return ids


def _adapter(execution: dict[str, Any]) -> dict[str, Any]:
    out = execution.get("output") or {}
    if isinstance(out, dict):
        return out.get("adapter_result") or out.get("http_result") or out
    return {}


def _status_code(adapter: dict[str, Any]) -> int | None:
    meta = adapter.get("response_metadata") or {}
    value = meta.get("status_code") or adapter.get("status_code")
    try:
        return int(value) if value is not None else None
    except Exception:
        return None


def _executed_live(execution: dict[str, Any]) -> bool:
    if bool(execution.get("executed_check") or execution.get("live_executed")):
        return True
    out = execution.get("output") or {}
    if isinstance(out, dict):
        adapter = out.get("adapter_result") or {}
        return bool(out.get("live_executed") or adapter.get("live_executed") or adapter.get("executed_live"))
    return False


def _hash(value: Any) -> str:
    return hashlib.sha256(str(value or "").encode()).hexdigest()


def _short_id(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, default=str).encode()).hexdigest()[:16]
