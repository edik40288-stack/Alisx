from __future__ import annotations

"""Canonical object ownership model for ALISX.

This package owns the object_id -> type -> owner -> tenant -> visibility ->
lifecycle map. Ownership proof modules may prove impact, but they should consume
``OBJECT_TRACKER.json`` instead of rebuilding object inventories ad hoc.
"""

from dataclasses import asdict, dataclass, field
from typing import Any
import hashlib
import json
import time

TRACKED_OBJECT_TYPES = (
    "user", "workspace", "project", "file", "invoice", "invite", "role", "team",
    "webhook", "api_key", "export", "token", "comment", "message",
)

SENSITIVE_OBJECT_TYPES = {"api_key", "token", "invoice", "export", "webhook", "file", "invite", "role", "user"}


def stable_id(*parts: Any) -> str:
    raw = json.dumps(parts, sort_keys=True, ensure_ascii=False, default=str)
    return hashlib.sha256(raw.encode()).hexdigest()[:20]


@dataclass(slots=True)
class TrackedObject:
    object_id: str
    object_type: str
    owner_actor_id: str = ""
    owner_role: str = "unknown"
    tenant_id: str = ""
    workspace_id: str = ""
    visibility: str = "unknown"
    lifecycle_state: str = "observed"
    source_request_ids: list[str] = field(default_factory=list)
    endpoints: list[str] = field(default_factory=list)
    roles_seen: list[str] = field(default_factory=list)
    status_codes: list[int] = field(default_factory=list)
    confidence: float = 0.5
    evidence: dict[str, Any] = field(default_factory=dict)

    @property
    def object_key(self) -> str:
        return f"{self.object_type}:{self.object_id}"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class OwnershipLink:
    object_key: str
    owner_actor_id: str
    owner_role: str
    tenant_id: str
    workspace_id: str
    confidence: float
    evidence: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class VisibilityRow:
    object_key: str
    object_type: str
    roles_seen: list[str]
    actors_seen: list[str]
    endpoints: list[str]
    status_codes: list[int]
    visibility: str
    risk_hint: str = ""
    confidence: float = 0.5

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class LifecycleEvent:
    object_key: str
    object_type: str
    event_type: str
    state: str
    actor_id: str
    role: str
    endpoint: str
    method: str
    request_id: str
    status: int | None = None
    confidence: float = 0.5
    evidence: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class ObjectTrackerResult:
    generated_at: float
    layer: str
    request_count: int
    object_count: int
    ownership_link_count: int
    visibility_row_count: int
    lifecycle_event_count: int
    objects: list[TrackedObject]
    ownership_links: list[OwnershipLink]
    visibility_matrix: list[VisibilityRow]
    lifecycle_events: list[LifecycleEvent]
    next_best_actions: list[str]

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["objects"] = [x.to_dict() for x in self.objects]
        data["ownership_links"] = [x.to_dict() for x in self.ownership_links]
        data["visibility_matrix"] = [x.to_dict() for x in self.visibility_matrix]
        data["lifecycle_events"] = [x.to_dict() for x in self.lifecycle_events]
        return data


def empty_result(request_count: int = 0) -> ObjectTrackerResult:
    return ObjectTrackerResult(
        generated_at=time.time(), layer="object_tracker", request_count=request_count,
        object_count=0, ownership_link_count=0, visibility_row_count=0, lifecycle_event_count=0,
        objects=[], ownership_links=[], visibility_matrix=[], lifecycle_events=[],
        next_best_actions=["Capture requests/responses with object identifiers, paired roles and tenant/workspace context to build OBJECT_TRACKER.json."],
    )
