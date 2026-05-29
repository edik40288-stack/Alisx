from __future__ import annotations

from typing import Any
from .surface_asset import SurfaceAsset, make_asset, normalize_host


def discover_graphql(assets: list[SurfaceAsset], reports: dict[str, Any], envs: list[Any]) -> list[SurfaceAsset]:
    out: list[SurfaceAsset] = []
    for a in assets:
        if "graphql" in (a.endpoint or "").lower() or "graphql" in a.tags:
            out.append(make_asset(host=a.host, endpoint=a.endpoint, service="graphql", technology="GraphQL", auth_required=a.auth_required, confidence=max(a.confidence, 0.78), source="graphql_discoverer", kind="endpoint", method=a.method or "POST", tags=list(a.tags) + ["graphql"], evidence={"derived_from": a.asset_id}))
    engine = reports.get("graphql_engine") or {}
    for op in _iter_items(engine):
        if not isinstance(op, dict):
            continue
        endpoint = op.get("endpoint") or op.get("target", {}).get("endpoint") or "/graphql"
        host = normalize_host(endpoint) or _first_host(envs)
        out.append(make_asset(host=host, endpoint=endpoint, service="graphql", technology="GraphQL", auth_required="likely", confidence=0.88, source="graphql_engine", kind="endpoint", method="POST", tags=["graphql", "graphql_engine"], evidence=op))
    inv = reports.get("graphql_inventory") or reports.get("graphql") or {}
    for op in _iter_items(inv):
        if not isinstance(op, dict):
            continue
        endpoint = op.get("endpoint") or op.get("url") or "/graphql"
        host = normalize_host(endpoint) or _first_host(envs)
        out.append(make_asset(host=host, endpoint=endpoint, service="graphql", technology="GraphQL", auth_required="likely", confidence=0.82, source="graphql_operation_inventory", kind="endpoint", method="POST", tags=["graphql"], evidence=op))
    return out


def _first_host(envs: list[Any]) -> str:
    for env in envs:
        h = normalize_host(getattr(env, "url", ""))
        if h:
            return h
    return "unknown.local"


def _iter_items(obj: Any):
    if isinstance(obj, list):
        yield from obj
    elif isinstance(obj, dict):
        for key in ("operations", "graphql_operations", "endpoints", "items", "mutation_candidates", "variable_mutation_plans", "batch_query_plans", "findings"):
            val = obj.get(key)
            if isinstance(val, list):
                yield from val
