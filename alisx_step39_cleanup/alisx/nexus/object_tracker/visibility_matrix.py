from __future__ import annotations

from collections import defaultdict
from .object_model import TrackedObject, VisibilityRow


def build_visibility_matrix(objects: list[TrackedObject]) -> list[VisibilityRow]:
    grouped: dict[str, list[TrackedObject]] = defaultdict(list)
    for obj in objects:
        grouped[obj.object_key].append(obj)
    rows: list[VisibilityRow] = []
    for key, vals in grouped.items():
        roles = sorted({r for v in vals for r in v.roles_seen if r})
        actors = sorted({v.owner_actor_id for v in vals if v.owner_actor_id})
        endpoints = sorted({e for v in vals for e in v.endpoints if e})[:30]
        statuses = sorted({s for v in vals for s in v.status_codes})
        visibility, risk = _visibility_and_risk(roles, statuses, actors)
        rows.append(VisibilityRow(
            object_key=key,
            object_type=vals[0].object_type,
            roles_seen=roles,
            actors_seen=actors,
            endpoints=endpoints,
            status_codes=statuses,
            visibility=visibility,
            risk_hint=risk,
            confidence=min(1.0, max(v.confidence for v in vals) + (0.08 if len(roles) > 1 else 0.0)),
        ))
    return sorted(rows, key=lambda r: (r.risk_hint != "", len(r.roles_seen), r.confidence), reverse=True)


def _visibility_and_risk(roles: list[str], statuses: list[int], actors: list[str]) -> tuple[str, str]:
    success = any(200 <= int(s) < 300 for s in statuses)
    denied = any(int(s) in {401, 403, 404} for s in statuses)
    if success and len(set(roles)) > 1:
        if any(r in roles for r in ("anonymous", "attacker")) and any(r in roles for r in ("victim", "owner", "admin-like", "member")):
            return "cross_role_visible", "possible_bola_or_tenant_boundary"
        return "multi_role_visible", "review_role_boundary"
    if success and len(actors) > 1:
        return "cross_actor_visible", "possible_ownership_boundary"
    if success:
        return "single_context_visible", ""
    if denied:
        return "denied", ""
    return "unknown", ""
