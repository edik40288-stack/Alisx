from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

from .operation_catalog import GraphQLOperationRecord


@dataclass(slots=True)
class GraphQLFieldAccess:
    field: str
    roles_seen: list[str]
    operations: list[str]
    object_refs: list[str] = field(default_factory=list)
    risk_hint: str = ""
    confidence: float = 0.65

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def build_field_access_matrix(records: list[GraphQLOperationRecord]) -> list[GraphQLFieldAccess]:
    by_field: dict[str, dict[str, Any]] = {}
    for rec in records:
        for f in rec.fields:
            slot = by_field.setdefault(f, {"roles": set(), "ops": set(), "objects": set(), "confidence": 0.6})
            slot["roles"].add(rec.role)
            slot["ops"].add(rec.operation_id)
            slot["objects"].update(rec.object_refs[:30])
            if rec.status and 200 <= int(rec.status) < 300:
                slot["confidence"] = max(slot["confidence"], 0.75)
    out: list[GraphQLFieldAccess] = []
    for field, slot in sorted(by_field.items()):
        roles = sorted(slot["roles"])
        risk = _risk_hint(field, roles, list(slot["objects"]))
        out.append(GraphQLFieldAccess(field, roles, sorted(slot["ops"])[:80], sorted(slot["objects"])[:80], risk, float(slot["confidence"])))
    return out


def _risk_hint(field: str, roles: list[str], objects: list[str]) -> str:
    low = field.lower()
    if any(x in low for x in ("admin", "role", "permission", "owner")) and any(r in roles for r in ("anonymous", "attacker", "guest")):
        return "field_level_authorization_review"
    if any(x in low for x in ("token", "secret", "apikey", "api_key", "session")):
        return "sensitive_field_exposure_review"
    if objects and len(roles) > 1:
        return "cross_role_object_access_review"
    return ""
