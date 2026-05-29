from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any

from .account_profile import AccountProfile


@dataclass(slots=True)
class ActorSwitchPlan:
    from_actor: str
    to_actor: str
    from_role: str
    to_role: str
    reason: str
    shared_tenant: bool = False
    shared_workspace: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def build_actor_switch_plans(profiles: list[AccountProfile]) -> list[ActorSwitchPlan]:
    out: list[ActorSwitchPlan] = []
    attackers = [p for p in profiles if p.role in {"attacker", "member", "anonymous", "invited", "expired", "billing-limited"}]
    victims = [p for p in profiles if p.role in {"victim", "owner", "admin-like", "member"}]
    for a in attackers:
        for v in victims:
            if a.actor_id == v.actor_id:
                continue
            shared_tenant = bool(a.tenant_id and a.tenant_id == v.tenant_id)
            shared_workspace = bool(a.workspace_id and a.workspace_id == v.workspace_id)
            reason = "cross_account_access_check"
            if shared_tenant or shared_workspace:
                reason = "same_tenant_role_boundary_check"
            if a.role == "anonymous":
                reason = "logged_out_boundary_check"
            out.append(ActorSwitchPlan(a.actor_id, v.actor_id, a.role, v.role, reason, shared_tenant, shared_workspace))
    return _dedupe(out)[:200]


def _dedupe(plans: list[ActorSwitchPlan]) -> list[ActorSwitchPlan]:
    seen: set[tuple[str, str, str]] = set()
    out: list[ActorSwitchPlan] = []
    for p in plans:
        key = (p.from_actor, p.to_actor, p.reason)
        if key in seen:
            continue
        seen.add(key)
        out.append(p)
    return out
