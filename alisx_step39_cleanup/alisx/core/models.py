from __future__ import annotations
from dataclasses import dataclass, field, asdict
from enum import Enum
from typing import Any, Dict, List, Optional
import hashlib, json, time

class Role(str, Enum):
    ATTACKER = "attacker"
    VICTIM = "victim"
    ANONYMOUS = "anonymous"
    BAD_AUTH = "bad_auth"
    UNKNOWN = "unknown"

class MethodClass(str, Enum):
    READ = "read"
    MUTATION = "mutation"
    UNKNOWN = "unknown"

@dataclass
class RequestEnvelope:
    source: str
    role: Role
    url: str
    method: str
    headers: Dict[str, str] = field(default_factory=dict)
    body: Any = None
    status: Optional[int] = None
    response_body: Any = None
    captured_at: Optional[str] = None

    @property
    def stable_id(self) -> str:
        raw = json.dumps({"url": self.url, "method": self.method, "body": self.body, "role": self.role.value}, sort_keys=True, default=str)
        return hashlib.sha256(raw.encode()).hexdigest()[:20]

@dataclass
class BusinessObject:
    value: str
    kind: str
    owner_role: Role = Role.UNKNOWN
    source: str = ""
    confidence: float = 0.5
    context: Dict[str, Any] = field(default_factory=dict)

@dataclass
class EndpointCapability:
    endpoint: str
    method: str
    method_class: MethodClass
    accepts: List[str] = field(default_factory=list)
    returns: List[str] = field(default_factory=list)
    sensitive_fields: List[str] = field(default_factory=list)
    noise_score: int = 0
    impact_score: int = 0
    seen_roles: List[str] = field(default_factory=list)

@dataclass
class Mission:
    id: str
    category: str
    title: str
    endpoint: str
    method: str
    priority: int
    role_matrix: List[str]
    object_kinds: List[str]
    hypothesis: str
    safe_to_run: bool
    mutation: bool = False
    steps: List[Dict[str, Any]] = field(default_factory=list)
    blockers: List[str] = field(default_factory=list)
    knowledge: Dict[str, Any] = field(default_factory=dict)

@dataclass
class Finding:
    title: str
    category: str
    severity: str
    endpoint: str
    confirmed: bool
    confidence: str
    evidence: Dict[str, Any]
    false_positive_checks: List[str] = field(default_factory=list)
    created_at: float = field(default_factory=time.time)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)
