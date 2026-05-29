from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

from alisx.analyzers.capabilities import normalize_endpoint
from alisx.core.models import RequestEnvelope
from .account_profile import AccountProfile


@dataclass(slots=True)
class PermissionMatrixEntry:
    endpoint: str
    method: str
    roles_seen: list[str]
    actor_ids: list[str]
    success_roles: list[str]
    denied_roles: list[str]
    status_by_role: dict[str, list[int]] = field(default_factory=dict)
    evidence_request_ids: list[str] = field(default_factory=list)
    boundary_hint: str = "unknown"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def build_permission_matrix(envs: list[RequestEnvelope], profile_by_request: dict[str, AccountProfile]) -> list[PermissionMatrixEntry]:
    rows: dict[tuple[str, str], dict[str, Any]] = {}
    for env in envs:
        rid = getattr(env, "stable_id", "")
        p = profile_by_request.get(rid)
        role = p.role if p else getattr(getattr(env, "role", "unknown"), "value", str(getattr(env, "role", "unknown")))
        actor_id = p.actor_id if p else "unknown"
        endpoint = normalize_endpoint(env.url)
        method = env.method.upper()
        key = (method, endpoint)
        row = rows.setdefault(key, {"roles": set(), "actors": set(), "success": set(), "denied": set(), "status": {}, "reqs": []})
        row["roles"].add(role)
        row["actors"].add(actor_id)
        status = int(env.status) if env.status is not None else 0
        row["status"].setdefault(role, set()).add(status)
        row["reqs"].append(rid)
        if 200 <= status < 400:
            row["success"].add(role)
        elif status in {401, 403, 404}:
            row["denied"].add(role)
    out: list[PermissionMatrixEntry] = []
    for (method, endpoint), row in rows.items():
        roles = sorted(row["roles"])
        success = sorted(row["success"])
        denied = sorted(row["denied"])
        hint = "role_boundary" if success and denied else "coverage_only"
        if "anonymous" in success and any(r in roles for r in ("owner", "victim", "admin-like")):
            hint = "anonymous_success_on_privileged_surface"
        out.append(PermissionMatrixEntry(
            endpoint=endpoint,
            method=method,
            roles_seen=roles,
            actor_ids=sorted(row["actors"]),
            success_roles=success,
            denied_roles=denied,
            status_by_role={k: sorted(v) for k, v in row["status"].items()},
            evidence_request_ids=list(dict.fromkeys(row["reqs"]))[:30],
            boundary_hint=hint,
        ))
    return sorted(out, key=lambda e: (e.boundary_hint != "role_boundary", -len(e.roles_seen), e.endpoint))
