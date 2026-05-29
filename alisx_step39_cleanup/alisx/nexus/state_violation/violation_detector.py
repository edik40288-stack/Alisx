from __future__ import annotations

from typing import Any


def build_state_facts(workflow: dict[str, Any], objects: dict[str, Any], identity: dict[str, Any], mutation: dict[str, Any], execution: dict[str, Any]) -> list[dict[str, Any]]:
    profiles = {str(p.get("actor_id")): p for p in (identity.get("profiles") or []) if isinstance(p, dict)}
    request_to_actor = identity.get("profile_by_request") or {}
    # profile_by_request may already be expanded or actor-id mapping depending on producer version.
    def actor_for(req: str) -> dict[str, Any]:
        raw = request_to_actor.get(req) if isinstance(request_to_actor, dict) else None
        if isinstance(raw, dict):
            return raw
        return profiles.get(str(raw), {})

    object_by_request: dict[str, list[dict[str, Any]]] = {}
    for obj in (objects.get("objects") or []):
        if not isinstance(obj, dict):
            continue
        for req in obj.get("source_request_ids") or []:
            object_by_request.setdefault(str(req), []).append(obj)

    exec_by_mutation: dict[str, list[dict[str, Any]]] = {}
    for e in (execution.get("results") or []):
        if isinstance(e, dict):
            exec_by_mutation.setdefault(str(e.get("mutation_id") or ""), []).append(e)
    mutation_by_request: dict[str, list[dict[str, Any]]] = {}
    for m in (mutation.get("candidates") or []):
        if not isinstance(m, dict):
            continue
        req = str((m.get("target") or {}).get("request_id") or "")
        if req:
            mutation_by_request.setdefault(req, []).append(m)

    facts: list[dict[str, Any]] = []
    for action in (workflow.get("actions") or []):
        if not isinstance(action, dict):
            continue
        req = str(action.get("request_id") or "")
        actor = actor_for(req)
        objs = object_by_request.get(req) or []
        if not objs:
            objs = [{"object_key": "", "object_type": _guess_object_type(action), "tenant_id": action.get("tenant_id") or actor.get("tenant_id") or "", "lifecycle_state": action.get("state_after") or "observed"}]
        mids = [str(m.get("mutation_id")) for m in mutation_by_request.get(req, []) if m.get("mutation_id")]
        eids = [str(e.get("execution_id")) for mid in mids for e in exec_by_mutation.get(mid, []) if e.get("execution_id")]
        for obj in objs:
            role = str(action.get("role") or actor.get("role") or "unknown").lower()
            status = action.get("status")
            success = _success(status)
            actor_tenant = str(action.get("tenant_id") or actor.get("tenant_id") or "")
            object_tenant = str(obj.get("tenant_id") or "")
            facts.append({
                "request_id": req,
                "actor_id": str(action.get("actor_id") or actor.get("actor_id") or ""),
                "role": role,
                "verified_email": bool(actor.get("verified_email")) if "verified_email" in actor else _verified_from_action(action),
                "billing_state": str(actor.get("billing_state") or "unknown").lower(),
                "endpoint": str(action.get("endpoint") or ""),
                "method": str(action.get("method") or "GET").upper(),
                "action_type": str(action.get("action_type") or "unknown"),
                "state_before": str(action.get("state_before") or "unknown"),
                "state_after": str(action.get("state_after") or "unknown"),
                "status": status,
                "success": success,
                "object_key": str(obj.get("object_key") or f"{obj.get('object_type','unknown')}:{obj.get('object_id','')}").strip(":"),
                "object_type": str(obj.get("object_type") or _guess_object_type(action)).lower(),
                "lifecycle_state": str(obj.get("lifecycle_state") or action.get("state_after") or "observed").lower(),
                "tenant_id": actor_tenant,
                "object_tenant_id": object_tenant,
                "tenant_mismatch": bool(actor_tenant and object_tenant and actor_tenant != object_tenant),
                "mutation_ids": mids,
                "execution_ids": eids,
                "observed_behavior": _observed(action, success),
            })
    # Add object-only lifecycle facts for deleted readable rows even without workflow action.
    for row in (objects.get("visibility_matrix") or []):
        if not isinstance(row, dict):
            continue
        if str(row.get("visibility") or "").lower() in {"cross_role", "public_or_shared"}:
            facts.append({
                "request_id": "", "actor_id": "", "role": "unknown", "verified_email": True, "billing_state": "unknown",
                "endpoint": (row.get("endpoints") or [""])[0] if isinstance(row.get("endpoints"), list) else "",
                "method": "GET", "action_type": "read_object", "success": any(200 <= int(s) < 400 for s in row.get("status_codes") or [] if str(s).isdigit()),
                "object_key": row.get("object_key") or "", "object_type": row.get("object_type") or "unknown",
                "lifecycle_state": "observed", "tenant_mismatch": False,
                "observed_behavior": "object visible across roles",
            })
    return facts


def _success(status: Any) -> bool:
    try:
        return 200 <= int(status) < 400
    except Exception:
        return False


def _verified_from_action(action: dict[str, Any]) -> bool:
    markers = " ".join(str(x).lower() for x in (action.get("markers") or []))
    return "email_unverified" not in markers and "unverified" not in markers


def _guess_object_type(action: dict[str, Any]) -> str:
    blob = f"{action.get('endpoint','')} {action.get('action_type','')}".lower()
    for typ in ("workspace", "project", "file", "invoice", "invite", "role", "team", "webhook", "api_key", "export", "token", "comment", "message", "user"):
        if typ in blob or typ.replace("_", "-") in blob:
            return typ
    return "unknown"


def _observed(action: dict[str, Any], success: bool) -> str:
    return "successful state transition" if success else "denied_or_failed transition"
