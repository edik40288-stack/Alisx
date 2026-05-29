from __future__ import annotations

import hashlib
import json
import time
from dataclasses import asdict, dataclass, field
from typing import Any
from urllib.parse import urlparse


@dataclass(frozen=True)
class GraphNode:
    node_id: str
    kind: str
    label: str
    properties: dict[str, Any] = field(default_factory=dict)
    confidence: float = 0.7

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class GraphEdge:
    edge_id: str
    source_id: str
    target_id: str
    relation: str
    properties: dict[str, Any] = field(default_factory=dict)
    confidence: float = 0.7

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ThreatGraphResult:
    generated_at: float
    layer: str
    node_count: int
    edge_count: int
    nodes: list[GraphNode]
    edges: list[GraphEdge]
    boundary_count: int
    risk_paths: list[dict[str, Any]]
    query_examples: list[str]
    storage: dict[str, Any]
    next_best_actions: list[str]

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["nodes"] = [n.to_dict() for n in self.nodes]
        data["edges"] = [e.to_dict() for e in self.edges]
        return data


def stable_id(kind: str, label: str, properties: dict[str, Any] | None = None) -> str:
    payload = {"kind": kind, "label": label, "properties": properties or {}}
    raw = json.dumps(payload, sort_keys=True, ensure_ascii=False, default=str)
    return f"{kind}:{hashlib.sha256(raw.encode()).hexdigest()[:20]}"


def edge_id(source_id: str, relation: str, target_id: str, properties: dict[str, Any] | None = None) -> str:
    raw = json.dumps({"s": source_id, "r": relation, "t": target_id, "p": properties or {}}, sort_keys=True, default=str)
    return f"edge:{hashlib.sha256(raw.encode()).hexdigest()[:20]}"


def make_node(kind: str, label: str, properties: dict[str, Any] | None = None, confidence: float = 0.7) -> GraphNode:
    props = properties or {}
    return GraphNode(stable_id(kind, label, props), kind, label, props, max(0.0, min(1.0, confidence)))


def make_edge(source_id: str, relation: str, target_id: str, properties: dict[str, Any] | None = None, confidence: float = 0.7) -> GraphEdge:
    props = properties or {}
    return GraphEdge(edge_id(source_id, relation, target_id, props), source_id, target_id, relation, props, max(0.0, min(1.0, confidence)))


def endpoint_template(url: str) -> str:
    parsed = urlparse(str(url))
    path = parsed.path or "/"
    parts = []
    for part in path.split("/"):
        if not part:
            continue
        low = part.lower()
        if part.isdigit() or len(part) >= 16 or "-" in part and any(ch.isdigit() for ch in part):
            parts.append("{id}")
        elif low in {"me", "self"}:
            parts.append("{self}")
        else:
            parts.append(part)
    return "/" + "/".join(parts)


def service_label(url: str) -> str:
    parsed = urlparse(str(url))
    return parsed.netloc or "local_capture"


def asset_label(url: str) -> str:
    host = service_label(url)
    parts = host.split(":", 1)[0].split(".")
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return host or "unknown_asset"
