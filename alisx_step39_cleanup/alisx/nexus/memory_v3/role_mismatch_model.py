from __future__ import annotations

from collections import Counter, defaultdict
from typing import Any

from .target_memory import endpoint_key, stable_id

_ROLE_WORDS = {"anonymous", "attacker", "victim", "member", "owner", "admin", "guest", "invited", "expired", "billing-limited", "billing_failed"}


def _key(row: dict[str, Any]) -> str:
    explicit = str(row.get("endpoint_key") or "").strip()
    if explicit:
        return explicit
    method = str(row.get("method") or "POST")
    endpoint = str(row.get("endpoint") or row.get("url") or row.get("action") or row.get("target_url") or "")
    return endpoint_key(method, endpoint)[0] if endpoint else ""


def build_role_mismatch_model(state_violation_report: dict[str, Any] | None, workflow_report: dict[str, Any] | None, identity_report: dict[str, Any] | None) -> list[dict[str, Any]]:
    """Identify endpoint/role combinations that deserve more budget because role state looks inconsistent."""
    score: Counter[str] = Counter()
    roles: dict[str, set[str]] = defaultdict(set)
    evidence: dict[str, list[dict[str, Any]]] = defaultdict(list)

    for row in ((state_violation_report or {}).get("findings") or []):
        if not isinstance(row, dict):
            continue
        key = _key(row)
        if not key:
            continue
        score[key] += 5
        role = str(row.get("role") or row.get("actor_role") or row.get("required_actor") or "")
        if role:
            roles[key].add(role)
        evidence[key].append({"source": "state_violation", "rule": row.get("rule_id") or row.get("type"), "role": role})

    for row in ((workflow_report or {}).get("broken_transition_findings") or []):
        if not isinstance(row, dict):
            continue
        key = _key(row)
        if not key:
            continue
        score[key] += 3
        role = str(row.get("role") or row.get("actor") or "")
        if role:
            roles[key].add(role)
        evidence[key].append({"source": "workflow_broken_transition", "type": row.get("type"), "role": role})

    for action in ((workflow_report or {}).get("actions") or []):
        if not isinstance(action, dict):
            continue
        key = _key(action)
        if not key:
            continue
        for field in ("role", "actor", "required_actor", "state_before", "state_after"):
            val = str(action.get(field) or "").lower()
            if val in _ROLE_WORDS:
                roles[key].add(val)
        if len(roles[key]) >= 2:
            score[key] += 1
            evidence[key].append({"source": "workflow_action", "roles": sorted(roles[key])[:8]})

    profiles = (identity_report or {}).get("profiles") or []
    if isinstance(profiles, list):
        global_roles = {str(p.get("role") or "").lower() for p in profiles if isinstance(p, dict) and p.get("role")}
        if len(global_roles) >= 2:
            for key in list(score.keys()):
                score[key] += 1
                roles[key].update(global_roles)

    out = []
    for key, value in score.items():
        confidence = min(1.0, value / 8.0)
        out.append({
            "model_id": "role_mismatch:" + stable_id(key, value, sorted(roles[key])),
            "endpoint_key": key,
            "score": int(value),
            "confidence": round(confidence, 3),
            "roles": sorted(roles[key])[:12],
            "priority_delta": round(min(18.0, value * 2.2), 3),
            "mutation_budget_multiplier": round(1.0 + min(0.8, value / 10.0), 3),
            "replay_count_delta": 1,
            "recommended_action": "expand_cross_account_role_matrix",
            "evidence": evidence[key][:12],
        })
    out.sort(key=lambda x: (-float(x.get("confidence", 0)), x.get("endpoint_key", "")))
    return out
