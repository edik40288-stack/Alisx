from __future__ import annotations

from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from .models import Edge, Endpoint, Param
from .util import json_load


def _params_from_schema(schema: dict[str, Any] | None) -> list[Param]:
    if not schema:
        return []
    raw_params = schema.get("params") or schema.get("parameters") or []
    params: list[Param] = []
    if isinstance(raw_params, list):
        for item in raw_params:
            if not isinstance(item, dict):
                continue
            params.append(Param(
                name=str(item.get("name") or item.get("key") or ""),
                location=str(item.get("location") or item.get("in") or "unknown"),
                type=str(item.get("type") or item.get("schema_type") or "String"),
                required=item.get("required", "unknown"),
                example=(item.get("examples") or [None])[0] if isinstance(item.get("examples"), list) and item.get("examples") else item.get("example"),
                source=str(item.get("source") or "stage1"),
            ))
    elif isinstance(raw_params, dict):
        for loc, values in raw_params.items():
            if isinstance(values, dict):
                for name, spec in values.items():
                    if isinstance(spec, dict):
                        ptype = spec.get("type", "String")
                        required = spec.get("required", "unknown")
                        example = spec.get("example")
                    else:
                        ptype, required, example = str(spec), "unknown", None
                    params.append(Param(name=str(name), location=str(loc), type=str(ptype), required=required, example=example))
    return [p for p in params if p.name]


def load_stage1_context(path: str | Path) -> tuple[dict[str, Any], list[Endpoint], list[Edge]]:
    ctx = json_load(path)
    nodes = ctx.get("nodes") or []
    raw_edges = ctx.get("edges") or []
    edges: list[Edge] = []
    for edge in raw_edges:
        if isinstance(edge, dict):
            edges.append(Edge(
                source=str(edge.get("source") or ""),
                target=str(edge.get("target") or ""),
                method=str(edge.get("method") or "GET").upper(),
                reason=str(edge.get("reason") or ""),
                action=str(edge.get("action") or ""),
                payload_schema=edge.get("payload_schema") if isinstance(edge.get("payload_schema"), dict) else {},
                metadata=edge.get("metadata") if isinstance(edge.get("metadata"), dict) else {},
            ))
    edge_by_target: dict[str, list[Edge]] = {}
    for e in edges:
        edge_by_target.setdefault(e.target, []).append(e)
    endpoints: list[Endpoint] = []
    for node in nodes:
        if not isinstance(node, dict):
            continue
        method = str(node.get("method") or "GET").upper()
        node_meta = node.get("metadata") if isinstance(node.get("metadata"), dict) else {}
        raw_url = str(node_meta.get("canonical_url") or node.get("canonical_url") or node.get("raw_url") or node.get("url") or node.get("path_template") or "")
        path_template = str(node.get("path_template") or urlparse(raw_url).path or raw_url)
        payload_schema = node.get("payload_schema") if isinstance(node.get("payload_schema"), dict) else {}
        content_type = str(node.get("content_type") or payload_schema.get("content_type") or "")
        if node.get("node_role") and "node_role" not in node_meta:
            node_meta["node_role"] = node.get("node_role")
        if node.get("canonical_url") and "canonical_url" not in node_meta:
            node_meta["canonical_url"] = node.get("canonical_url")
        incoming = edge_by_target.get(str(node.get("id") or ""), [])
        deps = [e.source for e in incoming]
        source_node = {}
        if incoming:
            source_node = {"edge_id": incoming[0].source + "->" + incoming[0].target, "source": incoming[0].source, "reason": incoming[0].reason, **(incoming[0].metadata or {})}
        validation_status = str(node.get("validation_status") or ("confirmed" if node.get("status_codes") else "unconfirmed"))
        validation = node.get("validation") if isinstance(node.get("validation"), dict) else {}
        validation.setdefault("status", validation_status)
        endpoints.append(Endpoint(
            id=str(node.get("id") or f"{method} {path_template}"),
            method=method,
            raw_url=raw_url,
            path_template=path_template,
            kind=str(node.get("kind") or "unknown"),
            content_type=content_type,
            params=_params_from_schema(payload_schema),
            auth_requirements=node.get("auth_requirements") if isinstance(node.get("auth_requirements"), dict) else (node.get("auth_layer") if isinstance(node.get("auth_layer"), dict) else {}),
            validation=validation,
            validation_status=validation_status,
            evidence=node.get("evidence") if isinstance(node.get("evidence"), list) else [],
            graphql_operation=node.get("graphql_operation"),
            source_node=source_node,
            metadata=node_meta,
            potential_dependencies=deps,
        ))
    return ctx, endpoints, edges
