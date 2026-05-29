from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

from .message_schema_learner import WebSocketMessageSchema, stable_ws_id


@dataclass(slots=True)
class WebSocketSubscription:
    subscription_id: str
    endpoint: str
    channel: str
    role: str = "unknown"
    actor_id: str = ""
    object_refs: list[str] = field(default_factory=list)
    state_hint: str = "unknown"
    confidence: float = 0.5
    evidence: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def map_subscriptions(schemas: list[WebSocketMessageSchema]) -> list[WebSocketSubscription]:
    out: list[WebSocketSubscription] = []
    seen: set[str] = set()
    for s in schemas:
        if not s.subscription_hint and s.message_type not in {"open", "surface_only"}:
            continue
        channel = _channel_for(s)
        sid = stable_ws_id("subscription", s.endpoint, s.role, channel, s.object_refs[:10])
        if sid in seen:
            continue
        seen.add(sid)
        out.append(WebSocketSubscription(
            subscription_id=sid,
            endpoint=s.endpoint,
            channel=channel,
            role=s.role,
            actor_id=s.actor_id,
            object_refs=s.object_refs[:50],
            state_hint=s.state_hint,
            confidence=0.78 if s.object_refs else 0.62,
            evidence={"schema_id": s.schema_id, "message_type": s.message_type, "keys": s.keys[:25]},
        ))
    return out


def _channel_for(s: WebSocketMessageSchema) -> str:
    for key in ("channel", "topic", "subscription", "event", "type"):
        for k in s.keys:
            if k.endswith(key):
                return key
    if "/" in s.endpoint:
        return s.endpoint.rstrip("/").split("/")[-1] or "root"
    return s.message_type or "unknown"
