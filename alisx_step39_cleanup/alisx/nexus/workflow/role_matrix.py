from __future__ import annotations

from collections import defaultdict
from .state_model import RoleMatrixEntry, WorkflowAction


def build_role_matrix(actions: list[WorkflowAction]) -> list[RoleMatrixEntry]:
    grouped: dict[tuple[str, str, str], list[WorkflowAction]] = defaultdict(list)
    for act in actions:
        grouped[(act.endpoint, act.action_type, act.method)].append(act)

    entries: list[RoleMatrixEntry] = []
    for (endpoint, action, method), rows in grouped.items():
        status_by_role: dict[str, list[int]] = defaultdict(list)
        evidence: list[str] = []
        success_roles: set[str] = set()
        denied_roles: set[str] = set()
        for row in rows:
            if row.status is not None:
                status_by_role[row.role].append(int(row.status))
            if row.allowed_like_success:
                success_roles.add(row.role)
            elif row.status in {401, 403, 404, 405}:
                denied_roles.add(row.role)
            evidence.append(row.request_id)
        roles = set(status_by_role) | success_roles | denied_roles
        asym = _asymmetry_score(success_roles, denied_roles, status_by_role)
        entries.append(RoleMatrixEntry(
            endpoint=endpoint,
            action_type=action,
            method=method,
            roles_seen=sorted(roles),
            success_roles=sorted(success_roles),
            denied_roles=sorted(denied_roles),
            status_by_role={k: sorted(set(v)) for k, v in status_by_role.items()},
            asymmetry_score=asym,
            evidence_request_ids=list(dict.fromkeys(evidence))[:20],
        ))
    entries.sort(key=lambda e: (e.asymmetry_score, len(e.success_roles), e.endpoint), reverse=True)
    return entries


def _asymmetry_score(success_roles: set[str], denied_roles: set[str], status_by_role: dict[str, list[int]]) -> int:
    score = 0
    if success_roles and denied_roles:
        score += 40
    if {"attacker", "anonymous", "bad_auth"} & success_roles:
        score += 45
    if "victim" in denied_roles and "attacker" in success_roles:
        score += 35
    if len(status_by_role) >= 2:
        score += 10
    return min(score, 100)
