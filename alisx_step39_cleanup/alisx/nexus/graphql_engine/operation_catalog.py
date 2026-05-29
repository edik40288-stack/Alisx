from __future__ import annotations

import hashlib
import json
import re
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from alisx.core.loader import load_dir
from alisx.nexus.graphql_smart import iter_graphql_operations, operation_risk, collect_entity_values, variables_only

_FIELD_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\b")
_INTROSPECTION_FIELDS = {"__schema", "__type", "__typename"}
_SKIP_WORDS = {"query", "mutation", "subscription", "fragment", "on", "true", "false", "null"}


@dataclass(slots=True)
class GraphQLOperationRecord:
    operation_id: str
    endpoint: str
    host: str
    role: str
    actor_id: str = ""
    kind: str = "query"
    name: str = "anonymous"
    risk: str = "unknown_guarded"
    fields: list[str] = field(default_factory=list)
    variables: dict[str, Any] = field(default_factory=dict)
    object_refs: list[str] = field(default_factory=list)
    status: int | None = None
    batched: bool = False
    request_id: str = ""
    source: str = "capture"
    evidence: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def build_operation_catalog(input_dir: str | Path, reports: dict[str, Any], top: int = 500) -> list[GraphQLOperationRecord]:
    envs = load_dir(input_dir) if Path(input_dir).exists() else []
    records: list[GraphQLOperationRecord] = []
    seen: set[str] = set()
    actor_by_role = _actor_by_role(reports)
    for env in envs:
        if not _looks_graphql(env.url, env.body):
            continue
        ops = iter_graphql_operations(env.body)
        for idx, op in enumerate(ops):
            variables = variables_only(env.body)
            if isinstance(variables, list):
                variables_for_op = variables[idx] if idx < len(variables) else {}
            else:
                variables_for_op = variables or {}
            if not isinstance(variables_for_op, dict):
                variables_for_op = {"_value": variables_for_op}
            query = op.query or ""
            fields = extract_fields(query, env.response_body)
            object_refs = sorted(collect_entity_values(variables_for_op, env.response_body))[:80]
            role = str(getattr(env.role, "value", env.role))
            rid = stable_operation_id(env.url, role, op.kind, op.name or "anonymous", variables_for_op, fields)
            if rid in seen:
                continue
            seen.add(rid)
            parsed = urlparse(str(env.url))
            records.append(GraphQLOperationRecord(
                operation_id=rid,
                endpoint=env.url,
                host=parsed.netloc or "local_capture",
                role=role,
                actor_id=actor_by_role.get(role, ""),
                kind=op.kind or "query",
                name=op.name or "anonymous",
                risk=operation_risk(op),
                fields=fields[:100],
                variables=variables_for_op,
                object_refs=object_refs,
                status=env.status,
                batched=bool(op.batched),
                request_id=env.stable_id,
                source=env.source,
                evidence={
                    "reason": op.reason,
                    "has_query": bool(op.query),
                    "query": op.query or "",
                    "operation_name": op.name or "anonymous",
                    "request_headers": dict(env.headers or {}),
                    "request_body": env.body,
                    "variable_keys": sorted(variables_for_op.keys())[:40],
                },
            ))
            if len(records) >= top:
                return records
    # Preserve legacy inventory as secondary source when raw captures are absent.
    for item in _iter_legacy_inventory(reports.get("graphql_inventory") or reports.get("graphql_operation_inventory") or {}):
        if len(records) >= top:
            break
        if not isinstance(item, dict):
            continue
        endpoint = str(item.get("endpoint") or "/graphql")
        role = str(item.get("role") or "unknown")
        for name in item.get("operation_names") or ["anonymous"]:
            rid = stable_operation_id(endpoint, role, str(item.get("operation_class") or "query"), str(name), {}, [])
            if rid in seen:
                continue
            seen.add(rid)
            records.append(GraphQLOperationRecord(
                operation_id=rid,
                endpoint=endpoint,
                host=urlparse(endpoint).netloc or "unknown.local",
                role=role,
                kind=str(item.get("operation_class") or "query"),
                name=str(name or "anonymous"),
                risk=",".join(item.get("risk_buckets") or item.get("risks") or ["unknown"]),
                object_refs=list(item.get("entity_values") or [])[:80],
                batched=False,
                source="graphql_operation_inventory",
                evidence={"legacy_inventory": item},
            ))
    return records


def extract_fields(query: Any, response_body: Any = None) -> list[str]:
    fields: set[str] = set()
    text = str(query or "")
    for token in _FIELD_RE.findall(text):
        low = token.lower()
        if low in _SKIP_WORDS or token.startswith("$") or token in _INTROSPECTION_FIELDS:
            continue
        fields.add(token)
    fields.update(_response_keys(response_body)[:80])
    return sorted(fields)[:120]


def _response_keys(value: Any, limit: int = 120) -> list[str]:
    keys: list[str] = []
    def walk(v: Any) -> None:
        if len(keys) >= limit:
            return
        if isinstance(v, dict):
            for k, item in v.items():
                sk = str(k)
                if sk and sk not in keys:
                    keys.append(sk)
                walk(item)
        elif isinstance(v, list):
            for item in v[:20]:
                walk(item)
    walk(value)
    return keys[:limit]


def _looks_graphql(url: str, body: Any) -> bool:
    if "graphql" in str(url).lower():
        return True
    return bool(iter_graphql_operations(body))


def stable_operation_id(endpoint: str, role: str, kind: str, name: str, variables: Any, fields: list[str]) -> str:
    raw = json.dumps({"endpoint": endpoint, "role": role, "kind": kind, "name": name, "variables": variables, "fields": fields[:40]}, sort_keys=True, ensure_ascii=False, default=str)
    return "gqlop_" + hashlib.sha256(raw.encode()).hexdigest()[:24]


def _actor_by_role(reports: dict[str, Any]) -> dict[str, str]:
    out: dict[str, str] = {}
    for actor in (reports.get("identity_lab") or {}).get("actors", []) or []:
        if isinstance(actor, dict):
            role = str(actor.get("role") or "")
            aid = str(actor.get("actor_id") or "")
            if role and aid:
                out[role] = aid
    return out


def _iter_legacy_inventory(obj: Any):
    if isinstance(obj, list):
        yield from obj
    elif isinstance(obj, dict):
        for key in ("operations", "graphql_operations", "records", "items"):
            val = obj.get(key)
            if isinstance(val, list):
                yield from val


def generated_at() -> float:
    return time.time()
