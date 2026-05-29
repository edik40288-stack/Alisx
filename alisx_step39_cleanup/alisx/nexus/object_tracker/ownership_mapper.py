from __future__ import annotations

from .object_model import OwnershipLink, TrackedObject


def build_ownership_links(objects: list[TrackedObject]) -> list[OwnershipLink]:
    out: dict[str, OwnershipLink] = {}
    for obj in objects:
        if not obj.owner_actor_id and not obj.tenant_id and not obj.workspace_id:
            continue
        confidence = obj.confidence
        if obj.owner_actor_id:
            confidence += 0.12
        if obj.tenant_id or obj.workspace_id:
            confidence += 0.08
        link = OwnershipLink(
            object_key=obj.object_key,
            owner_actor_id=obj.owner_actor_id,
            owner_role=obj.owner_role,
            tenant_id=obj.tenant_id,
            workspace_id=obj.workspace_id,
            confidence=min(1.0, confidence),
            evidence={"endpoints": obj.endpoints[:8], "source_request_ids": obj.source_request_ids[:8]},
        )
        old = out.get(link.object_key)
        if not old or link.confidence > old.confidence:
            out[link.object_key] = link
    return sorted(out.values(), key=lambda x: (x.tenant_id, x.owner_role, x.object_key))
