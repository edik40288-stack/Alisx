from __future__ import annotations

"""GraphQL-specific execution adapter for ALISX.

This module owns GraphQL replay mechanics only.  It can classify a GraphQL
observation as replayable/refuted/blocked, but final finding decisions remain
owned by DecisionEngine.  All network execution still goes through the raw HTTP
adapter that is called only from the unified executor path.
"""

import copy
import json
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Iterable

from alisx.corpus.graphql_operation_store import GraphQLOperationArtifact, operation_from_request
from alisx.executor.http_executor import HttpReplayExecutor
from alisx.core.env_policy import lab_max_power_enabled, lab_force_live_for_url


class GraphQLExecutionStatus(str, Enum):
    EXECUTED = "EXECUTED"
    DRY_RUN = "DRY_RUN"
    BLOCKED_BY_SAFETY = "BLOCKED_BY_SAFETY"
    INCONCLUSIVE = "INCONCLUSIVE"
    ERROR = "ERROR"


_MUTATION_RE = re.compile(r"\bmutation\b", re.IGNORECASE)
_QUERY_RE = re.compile(r"\b(query|subscription)\b", re.IGNORECASE)
_OPERATION_RE = re.compile(r"\b(query|mutation|subscription)\s+([A-Za-z0-9_]+)?", re.IGNORECASE)


@dataclass(frozen=True)
class GraphQLReplayResult:
    mode: str = "graphql-aware"
    success: bool = False
    reason: str = ""
    envelope: dict[str, Any] = field(default_factory=dict)
    metadata: dict[str, Any] = field(default_factory=dict)
    http_result: dict[str, Any] = field(default_factory=dict)
    live_executed: bool = False
    status: GraphQLExecutionStatus = GraphQLExecutionStatus.INCONCLUSIVE
    operation: str = ""
    variables_swapped: bool = False
    owner_marker_visible: bool | None = None
    result: str = "INCONCLUSIVE"
    adapter: str = "graphql_replay"

    def to_dict(self) -> dict[str, Any]:
        return {
            "mode": self.mode,
            "adapter": self.adapter,
            "success": self.success,
            "status": self.status.value,
            "reason": self.reason,
            "operation": self.operation,
            "variables_swapped": self.variables_swapped,
            "owner_marker_visible": self.owner_marker_visible,
            "result": self.result,
            "envelope": dict(self.envelope),
            "metadata": dict(self.metadata),
            "http_result": dict(self.http_result),
            "live_executed": self.live_executed,
            "decision_authority": "DecisionEngine",
            "executor_can_confirm": False,
        }


class GraphQLReplayExecutor:
    def __init__(self, http: HttpReplayExecutor | None = None) -> None:
        self.http = http or HttpReplayExecutor()

    def recover_operation(self, request: dict[str, Any]) -> GraphQLOperationArtifact | None:
        """Recover an operation artifact from a captured request."""
        return operation_from_request(request)

    def reconstruct_envelope(self, request: dict[str, Any]) -> dict[str, Any]:
        payload = _body_payload(request)
        artifact = operation_from_request(request)
        operation_name = (
            str(request.get("operationName") or payload.get("operationName") or request.get("graphql_operation_name") or "")
            or (artifact.operationName if artifact else "")
        )
        query = str(request.get("query") or payload.get("query") or request.get("graphql_query") or (artifact.query if artifact else "") or "")
        variables = request.get("variables") or payload.get("variables") or (artifact.variables if artifact else {}) or {}
        if not isinstance(variables, dict):
            variables = {}
        headers, repairs = self.add_required_headers(request.get("headers") or request.get("request_headers") or {}, operation_name)
        if not operation_name:
            operation_name = _operation_name_from_query(query)
            if operation_name:
                headers["x-apollo-operation-name"] = operation_name
                repairs.append("recover_operation_name_from_query")
        return {
            "operationName": operation_name,
            "query": query,
            "variables": variables,
            "headers": headers,
            "repairs": repairs,
            "kind": _operation_kind(query),
        }

    def add_required_headers(self, headers: dict[str, Any], operation_name: str = "") -> tuple[dict[str, str], list[str]]:
        out = {}
        for k, v in dict(headers or {}).items():
            name = str(k).lower().strip()
            if not name or name.startswith(":") or name in {"host", "content-length", "connection", "proxy-connection", "keep-alive", "transfer-encoding", "upgrade", "accept-encoding"}:
                continue
            if v is not None:
                out[name] = str(v)
        repairs: list[str] = []
        if "content-type" not in out:
            out["content-type"] = "application/json"
            repairs.append("add_content_type_json")
        if "apollo-require-preflight" not in out:
            out["apollo-require-preflight"] = "true"
            repairs.append("add_apollo_require_preflight")
        if operation_name and not out.get("x-apollo-operation-name"):
            out["x-apollo-operation-name"] = operation_name
            repairs.append("add_apollo_operation_name")
        else:
            out.setdefault("x-apollo-operation-name", operation_name or "")
        return out, repairs

    def validate_readonly_payload(self, envelope: dict[str, Any]) -> tuple[bool, str]:
        query = str(envelope.get("query") or "").strip()
        if not query:
            return False, "missing_graphql_query"
        if _MUTATION_RE.search(query) or _operation_kind(query) == "mutation":
            return False, "mutation_blocked_by_default"
        if not (_QUERY_RE.search(query) or query.startswith("{") or "__schema" in query):
            return False, "not_valid_readonly_graphql_payload"
        if not isinstance(envelope.get("variables") or {}, dict):
            return False, "invalid_graphql_variables"
        return True, "valid_readonly_graphql_payload"

    def variable_swap(self, request_or_envelope: dict[str, Any], replacements: dict[str, Any]) -> dict[str, Any]:
        envelope = self.reconstruct_envelope(request_or_envelope) if "query" not in request_or_envelope or "headers" not in request_or_envelope else copy.deepcopy(request_or_envelope)
        variables = dict(envelope.get("variables") or {})
        for path, value in replacements.items():
            key = str(path).split(".")[-1]
            if key in variables:
                variables[key] = value
        envelope["variables"] = variables
        envelope["variables_swapped"] = bool(replacements)
        envelope.setdefault("mutation", {})["variable_swap"] = dict(replacements)
        return envelope

    def safe_introspection_request(self, endpoint: str, *, operation_name: str = "IntrospectionQuery") -> dict[str, Any]:
        query = "query IntrospectionQuery { __schema { queryType { name } mutationType { name } types { name kind } } }"
        headers, repairs = self.add_required_headers({}, operation_name)
        return {"method": "POST", "url": endpoint, "operationName": operation_name, "query": query, "variables": {}, "headers": headers, "repairs": repairs}

    def field_expansion(self, query: str, fields: Iterable[str]) -> str:
        """Return a conservative read-only field expansion candidate."""
        if _MUTATION_RE.search(query or ""):
            return query
        extra = " ".join(str(field) for field in fields if field)
        if not extra:
            return query
        if "}" not in query:
            return query
        return str(query).rsplit("}", 1)[0].rstrip() + " " + extra + " }"

    def alias_test(self, query: str, *, alias: str = "alisxAlias") -> str:
        if _MUTATION_RE.search(query or ""):
            return query
        # Minimal alias marker that keeps the original query intact for planners.
        return f"# alias_test:{alias}\n{query}"

    def small_batch_test(self, envelopes: Iterable[dict[str, Any]]) -> dict[str, Any]:
        batch: list[dict[str, Any]] = []
        blocked: list[str] = []
        for envelope in envelopes:
            env = self.reconstruct_envelope(envelope) if "headers" not in envelope else dict(envelope)
            valid, reason = self.validate_readonly_payload(env)
            if valid:
                batch.append({"operationName": env.get("operationName"), "query": env.get("query"), "variables": env.get("variables") or {}})
            else:
                blocked.append(reason)
        return {"batch": batch, "blocked": blocked, "safe_to_post": bool(batch) and not blocked}

    def graphql_aware_replay(
        self,
        request: dict[str, Any],
        *,
        dry_run: bool = False,
        allow_mutation: bool = False,
        variable_replacements: dict[str, Any] | None = None,
    ) -> GraphQLReplayResult:
        explicit_dry_run = bool((request or {}).get("dry_run") or (request or {}).get("offline") or dry_run)
        if lab_max_power_enabled():
            allow_mutation = True
        if lab_force_live_for_url(str((request or {}).get("url") or "")) and not explicit_dry_run and not bool((request or {}).get("fixture_replay")):
            dry_run = False
            allow_mutation = bool(allow_mutation or (request or {}).get("allow_mutation") or lab_max_power_enabled())
            request = dict(request or {})
            request["dry_run"] = False
            request["offline"] = False
        elif explicit_dry_run:
            dry_run = True
        envelope = self.reconstruct_envelope(request)
        if variable_replacements:
            envelope = self.variable_swap(envelope, variable_replacements)
        valid, reason = self.validate_readonly_payload(envelope)
        if allow_mutation and reason == "mutation_blocked_by_default":
            valid = True
            reason = "mutation_allowed_by_lab_max_power" if lab_max_power_enabled() else "mutation_allowed_by_flag"
        if not valid:
            return GraphQLReplayResult(
                success=False,
                reason=reason,
                envelope=envelope,
                metadata={"repairs": envelope.get("repairs", []), "safe_to_post": False},
                status=GraphQLExecutionStatus.BLOCKED_BY_SAFETY if reason == "mutation_blocked_by_default" else GraphQLExecutionStatus.INCONCLUSIVE,
                operation=str(envelope.get("operationName") or ""),
                variables_swapped=bool(envelope.get("variables_swapped")),
                result="BLOCKED_BY_SAFETY" if reason == "mutation_blocked_by_default" else "INCONCLUSIVE",
            )

        executable = dict(request)
        executable["method"] = str(executable.get("method") or "POST").upper()
        executable["headers"] = envelope["headers"]
        executable["json"] = {
            "operationName": envelope.get("operationName"),
            "query": envelope.get("query"),
            "variables": envelope.get("variables") or {},
        }
        if dry_run:
            executable["fixture_replay"] = True
            executable["dry_run"] = True
            executable["offline"] = True
        fixture_replay = bool(request.get("fixture_replay") or executable.get("fixture_replay"))
        http_dry_run = True if dry_run else ((bool(request.get("dry_run") or request.get("offline"))) if (fixture_replay or not lab_force_live_for_url(str(request.get("url") or ""))) else False)
        http_result = self.http.raw_http_replay(executable, dry_run=http_dry_run).to_dict()
        response_text = str(http_result.get("body_sample") or json.dumps(http_result.get("response_metadata") or {}, default=str))
        owner_markers = _owner_markers(request, envelope)
        owner_visible = bool(owner_markers and any(marker in response_text for marker in owner_markers))
        local_result = "REFUTED" if envelope.get("variables_swapped") and not owner_visible else "INCONCLUSIVE"
        return GraphQLReplayResult(
            success=bool(http_result.get("success")),
            reason="live_graphql_executed" if http_result.get("live_executed") else http_result.get("reason", "graphql_envelope_replayable"),
            envelope=envelope,
            metadata={
                "operationName": envelope.get("operationName"),
                "repairs": envelope.get("repairs", []),
                "safe_to_post": True,
                "readonly_validated": reason != "mutation_allowed_by_lab_max_power",
                "mutation_allowed_by_lab_max_power": reason == "mutation_allowed_by_lab_max_power",
            },
            http_result=http_result,
            live_executed=bool(http_result.get("live_executed")),
            status=GraphQLExecutionStatus.EXECUTED if http_result.get("live_executed") else GraphQLExecutionStatus.DRY_RUN,
            operation=str(envelope.get("operationName") or ""),
            variables_swapped=bool(envelope.get("variables_swapped")),
            owner_marker_visible=owner_visible if owner_markers else None,
            result=local_result,
        )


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


def _operation_kind(query: str) -> str:
    match = _OPERATION_RE.search(query or "")
    if match:
        return match.group(1).lower()
    return "query" if query else "unknown"


def _operation_name_from_query(query: str) -> str:
    match = _OPERATION_RE.search(query or "")
    return (match.group(2) or "") if match else ""


def _owner_markers(request: dict[str, Any], envelope: dict[str, Any]) -> list[str]:
    markers: list[str] = []
    for source in (request.get("owner_markers"), request.get("private_markers"), envelope.get("owner_markers")):
        if isinstance(source, list):
            markers.extend(str(x) for x in source if x)
        elif isinstance(source, str) and source:
            markers.append(source)
    variables = envelope.get("variables") or {}
    if isinstance(variables, dict):
        for key, value in variables.items():
            if str(key).lower() in {"walletid", "wallet_id", "userid", "user_id", "ownerid", "owner_id"}:
                markers.append(str(value))
    return sorted(set(markers))
