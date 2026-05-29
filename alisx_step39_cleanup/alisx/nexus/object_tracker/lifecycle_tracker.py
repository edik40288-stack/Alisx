from __future__ import annotations

from alisx.core.models import RequestEnvelope
from .object_model import LifecycleEvent, TrackedObject


def build_lifecycle_events(env: RequestEnvelope, objects: list[TrackedObject], actor: dict | None = None) -> list[LifecycleEvent]:
    actor = actor or {}
    out: list[LifecycleEvent] = []
    for obj in objects:
        event_type = _event_type(env.method, obj.lifecycle_state)
        out.append(LifecycleEvent(
            object_key=obj.object_key,
            object_type=obj.object_type,
            event_type=event_type,
            state=obj.lifecycle_state,
            actor_id=str(actor.get("actor_id") or obj.owner_actor_id or ""),
            role=str(actor.get("role") or obj.owner_role or "unknown"),
            endpoint=obj.endpoints[0] if obj.endpoints else env.url,
            method=env.method.upper(),
            request_id=env.stable_id,
            status=env.status if isinstance(env.status, int) else None,
            confidence=obj.confidence,
            evidence={"source": env.source},
        ))
    return out


def _event_type(method: str, state: str) -> str:
    method = str(method or "GET").upper()
    if method == "POST":
        return "create_or_submit"
    if method in {"PUT", "PATCH"}:
        return "update"
    if method == "DELETE":
        return "delete"
    if "expired" in state or "revoked" in state:
        return "expire_or_revoke"
    if "pending" in state or "processing" in state:
        return "processing_state"
    return "read_or_observe"
