from __future__ import annotations

"""GraphQL Operation Store.

GraphQL requests are executable artifacts, not loose hints.  This store
normalizes operations captured from HAR/input files, browser logs, JS metadata,
persisted query records and legacy POST bodies into a replay-ready contract.
"""

import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

GRAPHQL_PREFLIGHT_HEADERS = {
    "content-type": "application/json",
    "apollo-require-preflight": "true",
}


@dataclass(frozen=True)
class GraphQLOperationArtifact:
    operation_id: str
    role: str
    endpoint: str
    operationName: str
    kind: str
    query: str
    variables: dict[str, Any] = field(default_factory=dict)
    headers_required: dict[str, str] = field(default_factory=dict)
    entity_bindings: dict[str, str] = field(default_factory=dict)
    safe_to_replay: bool = True
    state_changing: bool = False
    source_artifact: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "operation_id": self.operation_id,
            "role": self.role,
            "endpoint": self.endpoint,
            "operationName": self.operationName,
            "kind": self.kind,
            "query": self.query,
            "variables": dict(self.variables),
            "headers_required": dict(self.headers_required),
            "entity_bindings": dict(self.entity_bindings),
            "safe_to_replay": self.safe_to_replay,
            "state_changing": self.state_changing,
            "source_artifact": self.source_artifact,
            "metadata": dict(self.metadata),
        }

    def executable_envelope(self) -> dict[str, Any]:
        headers = dict(self.headers_required)
        headers.setdefault("content-type", "application/json")
        headers.setdefault("apollo-require-preflight", "true")
        headers.setdefault("x-apollo-operation-name", self.operationName)
        return {
            "operationName": self.operationName,
            "query": self.query,
            "variables": dict(self.variables),
            "headers": headers,
        }


class GraphQLOperationStore:
    def __init__(self, operations: Iterable[GraphQLOperationArtifact] | None = None) -> None:
        self._operations: dict[str, GraphQLOperationArtifact] = {}
        if operations:
            for op in operations:
                self.add(op)

    def add(self, artifact: GraphQLOperationArtifact) -> GraphQLOperationArtifact:
        self._operations[artifact.operation_id] = artifact
        return artifact

    def add_from_request(self, request: dict[str, Any]) -> GraphQLOperationArtifact | None:
        artifact = operation_from_request(request)
        if artifact:
            self.add(artifact)
        return artifact

    def add_many_from_requests(self, requests: Iterable[dict[str, Any]]) -> list[GraphQLOperationArtifact]:
        out: list[GraphQLOperationArtifact] = []
        for req in requests:
            op = self.add_from_request(req)
            if op:
                out.append(op)
        return out

    def get_by_operation_name(self, operation_name: str) -> list[GraphQLOperationArtifact]:
        return [op for op in self._operations.values() if op.operationName == operation_name]

    def readonly_operations(self) -> list[GraphQLOperationArtifact]:
        return [op for op in self._operations.values() if op.kind == "query" and op.safe_to_replay and not op.state_changing]

    def variable_swap_candidates(self, entity_type: str | None = None) -> list[dict[str, Any]]:
        candidates: list[dict[str, Any]] = []
        for op in self._operations.values():
            if not op.safe_to_replay:
                continue
            for path, binding in op.entity_bindings.items():
                if entity_type and entity_type not in binding and entity_type not in path:
                    continue
                candidates.append({
                    "operation_id": op.operation_id,
                    "operationName": op.operationName,
                    "endpoint": op.endpoint,
                    "path": path,
                    "binding": binding,
                    "probe_type": "graphql_variable_swap",
                })
        return candidates

    def all(self) -> list[GraphQLOperationArtifact]:
        return list(self._operations.values())

    def to_list(self) -> list[dict[str, Any]]:
        return [op.to_dict() for op in self.all()]

    def write_jsonl(self, path: str | Path) -> None:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("\n".join(json.dumps(op.to_dict(), ensure_ascii=False, sort_keys=True) for op in self.all()), encoding="utf-8")


_OPERATION_RE = re.compile(r"\b(query|mutation|subscription)\s+([A-Za-z0-9_]+)?", re.IGNORECASE)
_VARIABLE_MARKER_RE = re.compile(r'"?(userId|walletId|accountId|ownerId|organizationId|orgId|id)"?\s*[:=]\s*"?([A-Za-z0-9_.:-]+)"?')


def operation_from_request(request: dict[str, Any]) -> GraphQLOperationArtifact | None:
    endpoint = str(request.get("url") or request.get("endpoint") or "")
    body = _body_payload(request)
    looks_graphql = "graphql" in endpoint.lower() or any(k in body for k in ("query", "operationName", "variables")) or request.get("graphql_query")
    if not looks_graphql:
        return None

    query = str(request.get("query") or request.get("graphql_query") or body.get("query") or "")
    operation_name = str(request.get("operationName") or body.get("operationName") or request.get("graphql_operation_name") or "")
    kind, parsed_name = _parse_operation(query)
    operation_name = operation_name or parsed_name or _persisted_operation_name(body, request)
    variables = request.get("variables") or body.get("variables") or {}
    if not isinstance(variables, dict):
        variables = {}
    headers = _canonical_headers(request.get("headers") or request.get("request_headers") or {})
    if operation_name:
        headers.setdefault("x-apollo-operation-name", operation_name)
    else:
        headers.setdefault("x-apollo-operation-name", "")
    state_changing = kind == "mutation" or str(request.get("method", "POST")).upper() not in {"GET", "HEAD", "OPTIONS"} and _mutation_name(operation_name)
    try:
        from alisx.core.env_policy import lab_max_power_enabled
        safe_to_replay = True if lab_max_power_enabled() else not state_changing
    except Exception:
        safe_to_replay = not state_changing
    source = str(request.get("id") or request.get("request_id") or request.get("source_artifact") or endpoint or "graphql")
    operation_id = _operation_id(endpoint, operation_name, query, variables, source)
    return GraphQLOperationArtifact(
        operation_id=operation_id,
        role=str(request.get("role") or "unknown"),
        endpoint=endpoint,
        operationName=operation_name,
        kind=kind,
        query=query,
        variables=variables,
        headers_required=headers,
        entity_bindings=_infer_entity_bindings(variables, query),
        safe_to_replay=safe_to_replay,
        state_changing=state_changing,
        source_artifact=source,
        metadata={
            "method": str(request.get("method", "POST")).upper(),
            "sources": _infer_sources(request),
            "has_executable_request": bool(endpoint and (query or operation_name)),
            "dry_run": bool(request.get("dry_run")),
            "offline": bool(request.get("offline")),
            "source_request_id": request.get("id") or request.get("request_id"),
        },
    )


def operations_from_js_asset(source: str, *, endpoint: str = "", role: str = "unknown", source_artifact: str = "js_asset") -> list[GraphQLOperationArtifact]:
    operations: list[GraphQLOperationArtifact] = []
    for match in _OPERATION_RE.finditer(source or ""):
        start = max(0, match.start() - 20)
        end = min(len(source), match.end() + 800)
        query = source[match.start():end].split("`", 1)[0].split("\\n\\n", 1)[0]
        kind, name = _parse_operation(query)
        if not name:
            continue
        req = {"endpoint": endpoint, "role": role, "query": query, "operationName": name, "source_artifact": source_artifact}
        op = operation_from_request(req)
        if op:
            operations.append(op)
    return operations


def _body_payload(request: dict[str, Any]) -> dict[str, Any]:
    payload = request.get("json") or request.get("body") or request.get("postData") or request.get("graphql") or {}
    if isinstance(payload, dict) and "text" in payload and isinstance(payload.get("text"), str):
        payload = payload["text"]
    if isinstance(payload, str):
        try:
            parsed = json.loads(payload)
            return parsed if isinstance(parsed, dict) else {}
        except Exception:
            return {"raw": payload}
    return payload if isinstance(payload, dict) else {}


def _parse_operation(query: str) -> tuple[str, str]:
    match = _OPERATION_RE.search(query or "")
    if not match:
        return "query", ""
    return match.group(1).lower(), match.group(2) or ""


def _persisted_operation_name(body: dict[str, Any], request: dict[str, Any]) -> str:
    extensions = body.get("extensions") if isinstance(body, dict) else None
    if isinstance(extensions, dict):
        persisted = extensions.get("persistedQuery")
        if isinstance(persisted, dict) and persisted.get("sha256Hash"):
            return str(request.get("persisted_operation_name") or f"persisted_{str(persisted['sha256Hash'])[:12]}")
    return str(request.get("persisted_operation_name") or "")


def _canonical_headers(headers: dict[str, Any]) -> dict[str, str]:
    out = {str(k).lower(): str(v) for k, v in dict(headers or {}).items() if v is not None}
    for key, value in GRAPHQL_PREFLIGHT_HEADERS.items():
        out.setdefault(key, value)
    return out


def _infer_entity_bindings(variables: dict[str, Any], query: str) -> dict[str, str]:
    bindings: dict[str, str] = {}
    for key, value in variables.items():
        lowered = str(key).lower()
        if lowered in {"userid", "user_id", "ownerid", "owner_id"}:
            bindings[f"variables.{key}"] = "victim_uuid"
        elif lowered in {"walletid", "wallet_id"}:
            bindings[f"variables.{key}"] = "wallet_id"
        elif lowered.endswith("id"):
            bindings[f"variables.{key}"] = f"{key}_marker"
    if not bindings:
        for key, value in _VARIABLE_MARKER_RE.findall(query or ""):
            bindings[f"query.{key}"] = f"{key}_marker"
    return bindings


def _mutation_name(operation_name: str) -> bool:
    lowered = (operation_name or "").lower()
    return any(token in lowered for token in ("create", "update", "delete", "withdraw", "transfer", "reset", "kyc", "mutate"))


def _infer_sources(request: dict[str, Any]) -> list[str]:
    sources = []
    for key in ("har", "browser_capture", "js_bundle", "source_map", "persisted_query", "captured_post_body"):
        if request.get(key):
            sources.append(key)
    if request.get("postData") or request.get("body") or request.get("json"):
        sources.append("captured_post_body")
    return sorted(set(sources)) or ["input"]


def _operation_id(endpoint: str, operation_name: str, query: str, variables: dict[str, Any], source: str) -> str:
    raw = json.dumps({"endpoint": endpoint, "operationName": operation_name, "query": query, "variables": variables, "source": source}, sort_keys=True, default=str)
    return "gql_" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]
