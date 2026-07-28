from __future__ import annotations
from dataclasses import dataclass, field, asdict
from typing import Any

@dataclass
class ActorProfile:
    name: str
    headers: dict[str, str] = field(default_factory=dict)
    session_path: str = ""
    role: str = "unknown"

@dataclass
class ObjectRef:
    actor: str
    kind: str
    value: str
    source_endpoint: str = ""
    source_url: str = ""
    evidence_key: str = ""

@dataclass
class AttackTarget:
    endpoint_id: str
    method: str
    url: str
    kind: str
    score: int
    role: str
    reasons: list[str] = field(default_factory=list)

@dataclass
class ProfessionalCheck:
    id: str
    family: str
    actor: str
    baseline_actor: str
    endpoint_id: str
    method: str
    url: str
    headers: dict[str, str]
    body_text: str | None = None
    content_type: str = ""
    expected_rule: str = ""
    severity: str = "medium"
    evidence: dict[str, Any] = field(default_factory=dict)

@dataclass
class ProfessionalFinding:
    id: str
    family: str
    type: str
    severity: str
    confidence: str
    actor: str
    endpoint_id: str
    method: str
    url: str
    expected_rule: str
    signal: str
    evidence: dict[str, Any] = field(default_factory=dict)
    verification: dict[str, Any] = field(default_factory=dict)


def plain(obj: Any) -> Any:
    if hasattr(obj, "__dataclass_fields__"):
        return asdict(obj)
    if isinstance(obj, list):
        return [plain(x) for x in obj]
    if isinstance(obj, dict):
        return {str(k): plain(v) for k, v in obj.items()}
    return obj
