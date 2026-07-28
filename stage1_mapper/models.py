from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Literal

AuthStatus = Literal["ATTACHING", "LISTENING", "AUTH_MARKER_SEEN", "SNAPSHOTTING", "DETACHED", "FAILED"]
NodeKind = Literal["page", "api", "graphql", "form", "asset", "unknown"]
EdgeReason = Literal["link", "form", "ajax", "redirect", "seed", "js_path", "graphql_introspection", "interaction", "workflow"]
ValidationStatus = Literal["confirmed", "unconfirmed", "failed", "skipped"]


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def stable_hash(value: Any, length: int = 16) -> str:
    raw = json.dumps(value, sort_keys=True, ensure_ascii=False, default=str).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:length]


@dataclass(slots=True)
class AuthMarker:
    url: str
    method: str
    status: int | None
    reason: str
    request_id: str | None = None
    timestamp: str = field(default_factory=utc_now_iso)


@dataclass(slots=True)
class CsrfTokenRecord:
    token_name: str
    token_value: str
    source_page_url: str | None
    endpoint_url: str | None
    header_name: str | None = None
    form_field_name: str | None = None
    captured_at_epoch: float = 0.0
    ttl_seconds: int = 300


@dataclass(slots=True)
class CapturedEndpoint:
    url: str
    method: str
    status: int | None = None
    content_type: str | None = None
    request_headers: dict[str, str] = field(default_factory=dict)
    response_headers: dict[str, str] = field(default_factory=dict)
    post_data: str | None = None
    source: str = "network"
    source_page_url: str | None = None
    csrf_tokens: list[CsrfTokenRecord] = field(default_factory=list)
    timestamp: str = field(default_factory=utc_now_iso)


@dataclass(slots=True)
class SessionState:
    target_origin: str
    source_page_url: str
    cookies: list[dict[str, Any]]
    local_storage: dict[str, str]
    session_storage: dict[str, str]
    static_headers: dict[str, str]
    auth_markers: list[AuthMarker]
    captured_endpoints: list[CapturedEndpoint]
    indexed_db: dict[str, Any] = field(default_factory=dict)
    service_worker_cache: dict[str, Any] = field(default_factory=dict)
    ws_tokens: list[dict[str, Any]] = field(default_factory=list)
    csrf_mapping: dict[str, dict[str, Any]] = field(default_factory=dict)
    session_stability: dict[str, Any] = field(default_factory=dict)
    captured_at: str = field(default_factory=utc_now_iso)

    def auth_layer_summary(self) -> dict[str, Any]:
        bearer_sources: list[str] = []
        for scope_name, scope in (("localStorage", self.local_storage), ("sessionStorage", self.session_storage)):
            for key, val in scope.items():
                if isinstance(val, str) and ("bearer" in val.lower() or val.count(".") == 2 or "token" in key.lower()):
                    bearer_sources.append(f"{scope_name}:{key}")
        indexed_sources = []
        for db_name, db in (self.indexed_db or {}).items():
            if not isinstance(db, dict):
                continue
            for store_name, store in (db.get("stores") or {}).items():
                if isinstance(store, dict) and store.get("auth_like_keys"):
                    indexed_sources.append(f"indexedDB:{db_name}.{store_name}")
        return {
            "cookie_names": sorted({str(c.get("name")) for c in self.cookies if c.get("name")}),
            "storage_token_keys": sorted(bearer_sources),
            "indexed_db_sources": sorted(indexed_sources),
            "service_worker_cache_names": sorted((self.service_worker_cache or {}).get("cache_names", [])),
            "websocket_auth_signal_count": len(self.ws_tokens or []),
            "csrf_mapping_keys": sorted((self.csrf_mapping or {}).keys()),
            "header_names": sorted(self.static_headers.keys()),
            "session_stability": self.session_stability,
            "state_digest": stable_hash(self.redacted()),
        }

    def redacted(self) -> dict[str, Any]:
        data = asdict(self)
        for cookie in data.get("cookies", []):
            if "value" in cookie:
                cookie["value"] = "<redacted>"
        for section in ("local_storage", "session_storage"):
            data[section] = {k: "<redacted>" for k in data.get(section, {})}
        for item in data.get("ws_tokens", []):
            if isinstance(item, dict) and "value" in item:
                item["value"] = "<redacted>"
        for item in data.get("csrf_mapping", {}).values():
            if isinstance(item, dict) and "token_value" in item:
                item["token_value"] = "<redacted>"
        if isinstance(data.get("indexed_db"), dict):
            for db in data["indexed_db"].values():
                if isinstance(db, dict):
                    for store in (db.get("stores") or {}).values():
                        if isinstance(store, dict) and "sample_records" in store:
                            store["sample_records"] = "<redacted>"
        return data

    def to_json(self, redact: bool = False) -> str:
        return json.dumps(self.redacted() if redact else asdict(self), indent=2, ensure_ascii=False)

    @classmethod
    def from_json(cls, raw: str) -> "SessionState":
        data = json.loads(raw)
        data["auth_markers"] = [AuthMarker(**m) for m in data.get("auth_markers", [])]
        endpoints = []
        for e in data.get("captured_endpoints", []):
            e["csrf_tokens"] = [CsrfTokenRecord(**c) for c in e.get("csrf_tokens", [])]
            endpoints.append(CapturedEndpoint(**e))
        data["captured_endpoints"] = endpoints
        return cls(**data)


@dataclass(slots=True)
class ParamSpec:
    name: str
    location: Literal["query", "header", "body", "path", "cookie"]
    type: str
    required: bool | str = "unknown"
    examples: list[Any] = field(default_factory=list)
    source: str = "observed"


@dataclass(slots=True)
class PayloadSchema:
    content_type: str | None
    params: list[ParamSpec] = field(default_factory=list)
    raw_examples: list[Any] = field(default_factory=list)
    requires_body_discovery: bool = False

    def merge(self, other: "PayloadSchema") -> "PayloadSchema":
        merged: dict[tuple[str, str], ParamSpec] = {(p.location, p.name): p for p in self.params}
        for p in other.params:
            key = (p.location, p.name)
            if key not in merged:
                merged[key] = p
            else:
                old = merged[key]
                if old.required != True:
                    old.required = True if p.required is True else (old.required if old.required is not False else p.required)
                old.examples = (old.examples + p.examples)[:5]
                if old.type != p.type:
                    old.type = f"{old.type}|{p.type}" if p.type not in old.type.split("|") else old.type
        return PayloadSchema(
            content_type=self.content_type or other.content_type,
            params=list(merged.values()),
            raw_examples=(self.raw_examples + other.raw_examples)[:5],
            requires_body_discovery=self.requires_body_discovery or other.requires_body_discovery,
        )


@dataclass(slots=True)
class Node:
    id: str
    method: str
    raw_url: str
    path_template: str
    kind: NodeKind
    content_type: str | None = None
    payload_schema: PayloadSchema = field(default_factory=lambda: PayloadSchema(content_type=None))
    auth_layer: dict[str, Any] = field(default_factory=dict)
    auth_requirements: dict[str, Any] = field(default_factory=dict)
    status_codes: list[int] = field(default_factory=list)
    validation_status: ValidationStatus = "unconfirmed"
    evidence: list[str] = field(default_factory=list)
    seen_count: int = 1
    graphql_operation: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    def merge(self, other: "Node") -> None:
        self.seen_count += other.seen_count
        for code in other.status_codes:
            if code not in self.status_codes:
                self.status_codes.append(code)
        self.evidence = list(dict.fromkeys(self.evidence + other.evidence))[:50]
        self.payload_schema = self.payload_schema.merge(other.payload_schema)
        self.content_type = self.content_type or other.content_type
        self.auth_requirements = {**self.auth_requirements, **other.auth_requirements}
        if self.validation_status != "confirmed" and other.validation_status == "confirmed":
            self.validation_status = "confirmed"
        elif other.validation_status == "failed":
            self.validation_status = "failed"
        if not self.graphql_operation:
            self.graphql_operation = other.graphql_operation

        # Canonical graph support: one semantic node can have many raw URL
        # observations. Keep those observations as evidence instead of creating
        # duplicate vertices such as /login, /login?redirect=..., /login#main.
        existing_raw = list(self.metadata.get("raw_observations") or [])
        incoming_raw = list(other.metadata.get("raw_observations") or [])
        merged_raw = list(dict.fromkeys(existing_raw + incoming_raw))[:100]
        if merged_raw:
            self.metadata["raw_observations"] = merged_raw
            self.metadata["raw_observation_count"] = max(
                int(self.metadata.get("raw_observation_count") or 0),
                len(merged_raw),
            )
        for key in ("canonical_url", "canonical_template", "node_role", "cluster_id"):
            if key not in self.metadata and key in other.metadata:
                self.metadata[key] = other.metadata[key]
        self.metadata.update({k: v for k, v in other.metadata.items() if k not in self.metadata})


@dataclass(slots=True)
class Edge:
    id: str
    source: str
    target: str
    method: str
    reason: EdgeReason
    action: str | None = None
    payload_schema: PayloadSchema = field(default_factory=lambda: PayloadSchema(content_type=None))
    seen_count: int = 1
    metadata: dict[str, Any] = field(default_factory=dict)

    def merge(self, other: "Edge") -> None:
        self.seen_count += other.seen_count
        self.payload_schema = self.payload_schema.merge(other.payload_schema)
        self.action = self.action or other.action
        self.metadata.update({k: v for k, v in other.metadata.items() if k not in self.metadata})


@dataclass(slots=True)
class TargetContextSchema:
    target_origin: str
    generated_at: str
    auth_layer: dict[str, Any]
    nodes: list[Node]
    edges: list[Edge]
    stats: dict[str, Any]
    known_gaps: list[dict[str, Any]] = field(default_factory=list)
    schema_version: str = "stage1.context.v5"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
