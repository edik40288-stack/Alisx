from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

from .message_schema_learner import WebSocketMessageSchema, stable_ws_id


@dataclass(slots=True)
class WebSocketRoleComparison:
    comparison_id: str
    endpoint: str
    message_type: str
    roles_seen: list[str] = field(default_factory=list)
    actors_seen: list[str] = field(default_factory=list)
    object_refs: list[str] = field(default_factory=list)
    risk_hint: str = ""
    confidence: float = 0.5
    evidence: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def compare_roles(schemas: list[WebSocketMessageSchema]) -> list[WebSocketRoleComparison]:
    grouped: dict[tuple[str, str], list[WebSocketMessageSchema]] = {}
    for s in schemas:
        grouped.setdefault((s.endpoint, s.message_type), []).append(s)
    out: list[WebSocketRoleComparison] = []
    for (endpoint, mtype), rows in grouped.items():
        roles = sorted({r.role for r in rows if r.role and r.role != "unknown"})
        actors = sorted({r.actor_id for r in rows if r.actor_id})
        refs = sorted({ref for r in rows for ref in r.object_refs})[:80]
        risk = ""
        conf = 0.45
        if len(roles) >= 2 and refs:
            risk = "websocket_cross_role_object_visibility_review"
            conf = 0.72
        elif any(r in {"anonymous", "guest", "attacker"} for r in roles) and refs:
            risk = "websocket_low_trust_object_visibility_review"
            conf = 0.69
        elif len(roles) == 1 and rows and rows[0].server_push:
            risk = "websocket_single_role_server_push_needs_cross_account_capture"
            conf = 0.55
        if risk:
            out.append(WebSocketRoleComparison(
                comparison_id=stable_ws_id("role_cmp", endpoint, mtype, roles, refs[:20]),
                endpoint=endpoint,
                message_type=mtype,
                roles_seen=roles,
                actors_seen=actors,
                object_refs=refs,
                risk_hint=risk,
                confidence=conf,
                evidence={"schema_ids": [r.schema_id for r in rows[:30]], "directions": sorted({r.direction for r in rows})},
            ))
    return out
