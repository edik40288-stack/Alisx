from __future__ import annotations

from typing import Any

from .account_profile import AccountProfile, REQUIRED_ACTORS

ROLE_INTENT: dict[str, dict[str, Any]] = {
    "anonymous": {"purpose": "logged-out boundary", "expected_auth": False},
    "attacker": {"purpose": "low-privileged adversarial account", "expected_auth": True},
    "victim": {"purpose": "object owner / comparison account", "expected_auth": True},
    "member": {"purpose": "regular tenant member", "expected_auth": True},
    "owner": {"purpose": "workspace owner", "expected_auth": True},
    "admin-like": {"purpose": "admin-looking or privileged surface", "expected_auth": True},
    "invited": {"purpose": "pending invitation state", "expected_auth": False},
    "expired": {"purpose": "expired/revoked/disabled identity", "expected_auth": False},
    "billing-limited": {"purpose": "feature-gated billing state", "expected_auth": True},
    "unknown": {"purpose": "unclassified capture", "expected_auth": None},
}


def build_role_catalog(profiles: list[AccountProfile]) -> dict[str, Any]:
    roles_seen = sorted({p.role for p in profiles})
    by_role = {role: [] for role in roles_seen}
    for p in profiles:
        by_role.setdefault(p.role, []).append(p.actor_id)
    missing = [r for r in REQUIRED_ACTORS if r not in roles_seen]
    return {
        "required_roles": list(REQUIRED_ACTORS),
        "roles_seen": roles_seen,
        "missing_required_roles": missing,
        "coverage_ratio": round((len(REQUIRED_ACTORS) - len(missing)) / max(1, len(REQUIRED_ACTORS)), 3),
        "role_intent": {r: ROLE_INTENT.get(r, ROLE_INTENT["unknown"]) for r in sorted(set(roles_seen) | set(REQUIRED_ACTORS))},
        "actors_by_role": by_role,
    }
