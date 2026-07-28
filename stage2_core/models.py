from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass
class Param:
    name: str
    location: str
    type: str = "String"
    required: str | bool = "unknown"
    example: Any = None
    source: str = "stage1"


@dataclass
class Endpoint:
    id: str
    method: str
    raw_url: str
    path_template: str
    kind: str
    content_type: str = ""
    params: list[Param] = field(default_factory=list)
    auth_requirements: dict[str, Any] = field(default_factory=dict)
    validation: dict[str, Any] = field(default_factory=dict)
    validation_status: str = "unconfirmed"
    evidence: list[Any] = field(default_factory=list)
    graphql_operation: dict[str, Any] | str | None = None
    source_node: dict[str, Any] = field(default_factory=dict)
    metadata: dict[str, Any] = field(default_factory=dict)
    sensitivity: str = "unknown"
    potential_dependencies: list[str] = field(default_factory=list)


@dataclass
class Edge:
    source: str
    target: str
    method: str
    reason: str
    action: str = ""
    payload_schema: dict[str, Any] = field(default_factory=dict)
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class RequestSpec:
    endpoint_id: str
    method: str
    url: str
    headers: dict[str, str]
    body: bytes | None = None
    body_text: str | None = None
    content_type: str = ""
    workflow_id: str | None = None
    notes: list[str] = field(default_factory=list)


@dataclass
class ResponseRecord:
    status: int
    headers: dict[str, str]
    body_sample: str
    body_sha256: str
    elapsed_seconds: float
    content_type: str = ""
    error: str | None = None
    rate_limited: bool = False


@dataclass
class Mutation:
    id: str
    endpoint_id: str
    mutation_type: str
    parameter: str
    location: str
    original_value: Any
    mutated_value: Any
    executable: bool
    reason: str
    risk: str = "low"
    env_flag: str = ""
    notes: list[str] = field(default_factory=list)


@dataclass
class MutationResult:
    mutation: Mutation
    baseline: ResponseRecord | None
    mutated: ResponseRecord | None
    anomalies: list[dict[str, Any]] = field(default_factory=list)
    finding: dict[str, Any] | None = None
    poc: dict[str, Any] | None = None


def to_plain(obj: Any) -> Any:
    if hasattr(obj, "__dataclass_fields__"):
        return asdict(obj)
    if isinstance(obj, list):
        return [to_plain(x) for x in obj]
    if isinstance(obj, dict):
        return {str(k): to_plain(v) for k, v in obj.items()}
    return obj
