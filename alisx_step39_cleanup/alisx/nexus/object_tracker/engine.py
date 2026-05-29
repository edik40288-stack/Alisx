from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

from alisx.core.loader import load_dir
from .lifecycle_tracker import build_lifecycle_events
from .object_extractor import extract_objects_from_envelope
from .object_model import ObjectTrackerResult, TrackedObject, empty_result
from .ownership_mapper import build_ownership_links
from .visibility_matrix import build_visibility_matrix


def run_object_tracker(input_dir: str | Path = "data/input", reports_dir: str | Path = "data/reports", top: int = 500) -> ObjectTrackerResult:
    """Build the canonical object ownership/lifecycle map.

    This layer is passive. It consumes capture plus IDENTITY_LAB.json and emits
    ``OBJECT_TRACKER.json`` for workflow, mutation, threat graph, prioritization,
    proof and memory. It does not prove impact by itself and does not execute.
    """
    input_dir = Path(input_dir)
    reports_dir = Path(reports_dir)
    reports_dir.mkdir(parents=True, exist_ok=True)
    envs = load_dir(input_dir) if input_dir.exists() else []
    if not envs:
        result = empty_result(0)
        _write(result, reports_dir)
        return result

    identity = _load_identity(reports_dir)
    objects_by_key: dict[str, TrackedObject] = {}
    lifecycle_events = []
    for env in envs:
        actor = identity.get("profile_by_request", {}).get(env.stable_id, {})
        objs = extract_objects_from_envelope(env, actor)
        for obj in objs:
            _merge_object(objects_by_key, obj)
        lifecycle_events.extend(build_lifecycle_events(env, objs, actor))
    objects = sorted(objects_by_key.values(), key=lambda o: (o.object_type, o.object_id))[: max(top, 1) * 2]
    ownership_links = build_ownership_links(objects)[: max(top, 1) * 2]
    visibility_matrix = build_visibility_matrix(objects)[: max(top, 1) * 2]
    lifecycle_events = _dedupe_lifecycle(lifecycle_events)[: max(top, 1) * 3]
    result = ObjectTrackerResult(
        generated_at=time.time(), layer="object_tracker", request_count=len(envs),
        object_count=len(objects), ownership_link_count=len(ownership_links),
        visibility_row_count=len(visibility_matrix), lifecycle_event_count=len(lifecycle_events),
        objects=objects[:top], ownership_links=ownership_links[:top], visibility_matrix=visibility_matrix[:top], lifecycle_events=lifecycle_events[:top],
        next_best_actions=_next_best_actions(objects, visibility_matrix, ownership_links),
    )
    _write(result, reports_dir)
    return result


def _load_identity(reports_dir: Path) -> dict[str, Any]:
    path = reports_dir / "IDENTITY_LAB.json"
    if not path.exists():
        return {"profile_by_request": {}}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return {"profile_by_request": {}}
    profiles = {str(p.get("actor_id")): p for p in (data.get("profiles") or []) if isinstance(p, dict)}
    by_request = data.get("profile_by_request") or {}
    mapped = {str(req): profiles.get(str(actor_id), {}) for req, actor_id in by_request.items()} if isinstance(by_request, dict) else {}
    data["profile_by_request"] = mapped
    return data


def _merge_object(out: dict[str, TrackedObject], obj: TrackedObject) -> None:
    key = obj.object_key
    if key not in out:
        out[key] = obj
        return
    cur = out[key]
    cur.source_request_ids = list(dict.fromkeys(cur.source_request_ids + obj.source_request_ids))[:300]
    cur.endpoints = list(dict.fromkeys(cur.endpoints + obj.endpoints))[:300]
    cur.roles_seen = sorted(set(cur.roles_seen) | set(obj.roles_seen))
    cur.status_codes = sorted(set(cur.status_codes) | set(obj.status_codes))
    cur.confidence = max(cur.confidence, obj.confidence)
    cur.owner_actor_id = cur.owner_actor_id or obj.owner_actor_id
    cur.owner_role = cur.owner_role if cur.owner_role != "unknown" else obj.owner_role
    cur.tenant_id = cur.tenant_id or obj.tenant_id
    cur.workspace_id = cur.workspace_id or obj.workspace_id
    if cur.visibility == "unknown" and obj.visibility != "unknown":
        cur.visibility = obj.visibility
    if cur.lifecycle_state == "observed" and obj.lifecycle_state != "observed":
        cur.lifecycle_state = obj.lifecycle_state


def _dedupe_lifecycle(events):
    seen = set(); out = []
    for ev in events:
        key = (ev.object_key, ev.event_type, ev.endpoint, ev.method, ev.role, ev.status)
        if key in seen:
            continue
        seen.add(key); out.append(ev)
    return sorted(out, key=lambda e: (e.object_type, e.object_key, e.event_type))


def _next_best_actions(objects, visibility_rows, links) -> list[str]:
    actions = [
        "Use OBJECT_TRACKER.json as the single object/ownership/lifecycle inventory; do not rebuild object maps inside hunters.",
        "Feed object_key, owner_actor_id, tenant_id and visibility rows into Mutation Engine, Guarded Executor, Replay Harness and Proof Core.",
    ]
    if any(r.risk_hint for r in visibility_rows):
        actions.append("Prioritize visibility rows with risk_hint for BOLA/tenant-boundary replay, but require cross-account proof before confirmation.")
    if not any(o.owner_actor_id for o in objects):
        actions.append("Run Identity Lab before Object Tracker or capture actor-labelled sessions to attach owners to objects.")
    if not links:
        actions.append("Capture responses containing owner/tenant/workspace IDs so ownership links are stronger than endpoint-only inference.")
    return list(dict.fromkeys(actions))[:8]


def _write(result: ObjectTrackerResult, reports_dir: Path) -> None:
    data = result.to_dict()
    (reports_dir / "OBJECT_TRACKER.json").write_text(json.dumps(data, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    (reports_dir / "OBJECT_TRACKER.md").write_text(_markdown(data), encoding="utf-8")
    diagnostic = _diagnostic(data)
    (reports_dir / "OBJECT_QUALITY_DIAGNOSTIC.json").write_text(json.dumps(diagnostic, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    (reports_dir / "OBJECT_QUALITY_DIAGNOSTIC.md").write_text(_diagnostic_markdown(diagnostic), encoding="utf-8")


def _rate(part: int, whole: int) -> float:
    return round(float(part) / float(whole), 4) if whole else 0.0


def _diagnostic(data: dict[str, Any]) -> dict[str, Any]:
    objects = [o for o in (data.get("objects") or []) if isinstance(o, dict)]
    links = [l for l in (data.get("ownership_links") or []) if isinstance(l, dict)]
    visibility = [v for v in (data.get("visibility_matrix") or []) if isinstance(v, dict)]
    lifecycle = [e for e in (data.get("lifecycle_events") or []) if isinstance(e, dict)]
    total = len(objects)
    with_owner = [o for o in objects if o.get("owner_actor_id") or str(o.get("owner_role") or "unknown") != "unknown"]
    with_tenant = [o for o in objects if o.get("tenant_id") or o.get("workspace_id")]
    with_state = [o for o in objects if str(o.get("lifecycle_state") or "observed") != "observed"]
    multi_role = [v for v in visibility if len(v.get("roles_seen") or []) > 1]
    risk_rows = [v for v in visibility if v.get("risk_hint")]
    readback_like = [o for o in objects if any(str(ep).split("?", 1)[0].lower().endswith(("/" + str(o.get("object_id") or ""), "/" + str(o.get("object_id") or "") + "/")) or str(o.get("object_id") or "") in str(ep) for ep in (o.get("endpoints") or []))]
    strong = [o for o in objects if (o.get("owner_actor_id") or str(o.get("owner_role") or "unknown") != "unknown") and (o.get("tenant_id") or o.get("workspace_id") or str(o.get("visibility") or "unknown") != "unknown")]
    medium = [o for o in objects if o not in strong and (o.get("owner_actor_id") or str(o.get("owner_role") or "unknown") != "unknown" or o.get("endpoints"))]
    weak = [o for o in objects if o not in strong and o not in medium]
    return {
        "layer": "object_quality_diagnostic",
        "request_count": int(data.get("request_count") or 0),
        "object_count": total,
        "objects_with_owner": len(with_owner),
        "objects_with_tenant_or_workspace": len(with_tenant),
        "objects_with_lifecycle_state": len(with_state),
        "objects_with_readback_hint": len(readback_like),
        "ownership_link_count": len(links),
        "visibility_row_count": len(visibility),
        "multi_role_visibility_rows": len(multi_role),
        "risk_visibility_rows": len(risk_rows),
        "lifecycle_event_count": len(lifecycle),
        "rates": {
            "owner_binding_rate": _rate(len(with_owner), total),
            "tenant_binding_rate": _rate(len(with_tenant), total),
            "state_binding_rate": _rate(len(with_state), total),
            "readback_hint_rate": _rate(len(readback_like), total),
            "strong_object_rate": _rate(len(strong), total),
        },
        "confidence_buckets": {"STRONG": len(strong), "MEDIUM": len(medium), "WEAK": len(weak)},
        "next_best_actions": _diagnostic_actions(total, len(with_owner), len(with_tenant), len(with_state), len(readback_like), len(risk_rows)),
    }


def _diagnostic_actions(total: int, owners: int, tenants: int, states: int, readbacks: int, risks: int) -> list[str]:
    actions: list[str] = []
    if not total:
        actions.append("No objects materialized; capture authenticated API responses and request bodies, not only pages/assets.")
    if total and owners / max(total, 1) < 0.35:
        actions.append("Owner binding is weak; run paired attacker/victim capture and preserve account/user/owner markers from responses.")
    if total and tenants / max(total, 1) < 0.20:
        actions.append("Tenant/workspace context is weak; prioritize org/team/project/workspace endpoints before mutation.")
    if total and states / max(total, 1) < 0.15:
        actions.append("Lifecycle state is weak; capture before/after readback around create/update/approve/delete flows.")
    if total and readbacks / max(total, 1) < 0.35:
        actions.append("Readback hints are weak; do not confirm state bugs without a same-object read path.")
    if risks:
        actions.append("Prioritize risk visibility rows for targeted cross-role replay; avoid shotgun mutations.")
    return actions or ["Object map quality is acceptable for targeted mutation; proceed with proof-gated verification."]


def _diagnostic_markdown(data: dict[str, Any]) -> str:
    lines = [
        "# Object Quality Diagnostic", "",
        "Measures whether the object tracker sees object → owner → tenant/workspace → state/readback strongly enough for targeted workflow mutation.", "",
        f"- requests: **{data.get('request_count', 0)}**",
        f"- objects: **{data.get('object_count', 0)}**",
        f"- owner-bound objects: **{data.get('objects_with_owner', 0)}**",
        f"- tenant/workspace-bound objects: **{data.get('objects_with_tenant_or_workspace', 0)}**",
        f"- lifecycle-state objects: **{data.get('objects_with_lifecycle_state', 0)}**",
        f"- readback-hint objects: **{data.get('objects_with_readback_hint', 0)}**",
        f"- risk visibility rows: **{data.get('risk_visibility_rows', 0)}**",
        "", "## Rates",
    ]
    for k, v in (data.get("rates") or {}).items():
        lines.append(f"- `{k}`: `{v}`")
    lines += ["", "## Confidence buckets"]
    for k, v in (data.get("confidence_buckets") or {}).items():
        lines.append(f"- `{k}`: **{v}**")
    lines += ["", "## Next best actions"]
    for a in data.get("next_best_actions") or []:
        lines.append(f"- {a}")
    return "\n".join(lines) + "\n"


def _markdown(data: dict[str, Any]) -> str:
    lines = [
        "# Object Tracker", "",
        "Canonical object ownership/lifecycle layer. Owns object_id → type → owner → tenant → visibility → lifecycle for downstream workflow, mutation, graph, prioritization, replay and proof.", "",
        f"- requests: **{data.get('request_count', 0)}**",
        f"- objects: **{data.get('object_count', 0)}**",
        f"- ownership links: **{data.get('ownership_link_count', 0)}**",
        f"- visibility rows: **{data.get('visibility_row_count', 0)}**",
        f"- lifecycle events: **{data.get('lifecycle_event_count', 0)}**", "",
        "## High-signal visibility rows",
    ]
    for row in (data.get("visibility_matrix") or [])[:50]:
        if row.get("risk_hint") or len(row.get("roles_seen") or []) > 1:
            lines.append(f"- `{row.get('object_key')}` visibility={row.get('visibility')} roles={','.join(row.get('roles_seen') or [])} risk={row.get('risk_hint') or '-'}")
    lines += ["", "## Top objects"]
    for obj in (data.get("objects") or [])[:60]:
        lines.append(f"- `{obj.get('object_type')}:{obj.get('object_id')}` owner={obj.get('owner_role')}/{obj.get('owner_actor_id') or '-'} tenant={obj.get('tenant_id') or '-'} visibility={obj.get('visibility')} lifecycle={obj.get('lifecycle_state')} conf={obj.get('confidence')}")
    lines += ["", "## Next best actions"]
    for a in data.get("next_best_actions") or []:
        lines.append(f"- {a}")
    return "\n".join(lines) + "\n"
