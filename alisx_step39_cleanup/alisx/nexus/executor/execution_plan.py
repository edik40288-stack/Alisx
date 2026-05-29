from __future__ import annotations

"""Canonical Guarded Executor plan model.

This package owns execution policy for Mutation Engine candidates. It does not
own mutation generation, replay proof, or final proof contracts. Legacy nexus
executor symbols are re-exported from ``alisx.nexus.legacy_executor`` for
compatibility, but new mutation-plan execution must flow through this package.
"""

from dataclasses import asdict, dataclass, field
from typing import Any
import hashlib
import json
import time
from urllib.parse import urlparse

from alisx.core.env_policy import env_target_url

SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
CONDITIONAL_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


@dataclass(slots=True)
class ExecutionPlan:
    execution_id: str
    mutation_id: str
    target_url: str
    method: str
    headers: dict[str, str] = field(default_factory=dict)
    body: Any = None
    mutation_family: str = "unknown"
    mutation_reason: str = "unknown"
    expected_signal: str = "differential_required"
    required_actor: str = "unknown"
    required_state: str = "unknown"
    safety_profile: str = "guarded_dry_run"
    destructive_risk: str = "unknown"
    requires_replay_approval: bool = True
    requires_state_snapshot: bool = True
    execution_policy: dict[str, Any] = field(default_factory=dict)
    safe_replay_count: int = 2
    proof_requirements: dict[str, Any] = field(default_factory=dict)
    priority: int = 0
    source_request_id: str = ""
    evidence: dict[str, Any] = field(default_factory=dict)

    @property
    def host(self) -> str:
        return urlparse(self.target_url).netloc.lower()

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class ExecutionBatchPolicy:
    allowed_hosts: list[str] = field(default_factory=list)
    allowed_methods: list[str] = field(default_factory=lambda: sorted(SAFE_METHODS))
    max_total: int = 25
    max_per_host: int = 8
    max_per_method: int = 12
    require_live_env: bool = True
    dry_run_default: bool = True
    allow_state_changing: bool = False
    require_replay_approval_for_live: bool = True
    timeout_seconds: float = 10.0
    min_interval_seconds: float = 0.25

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class GuardDecision:
    allowed: bool
    dry_run: bool
    reason: str
    checks: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _repair_plan_url(value: Any) -> str:
    raw = str(value or "").strip()
    if not raw:
        return ""
    parsed = urlparse(raw)
    if parsed.scheme in {"http", "https", "ws", "wss"}:
        return raw
    base = env_target_url().rstrip("/")
    if not base:
        return raw
    base_parsed = urlparse(base)
    scheme = base_parsed.scheme or "http"
    target_host = (base_parsed.hostname or "").lower()
    if raw.startswith("/"):
        return base + raw
    first = raw.split("/", 1)[0].lower().strip("[]")
    first_host = first.split(":", 1)[0]
    if first_host and (first_host == target_host or first_host in {"localhost", "127.0.0.1", "::1"} or first_host.startswith("127.")):
        return f"{scheme}://{raw}"
    if ":" not in first and "." not in first:
        return base + "/" + raw.lstrip("/")
    return raw


def stable_execution_id(candidate: dict[str, Any], target_url: str, method: str) -> str:
    raw = json.dumps({
        "mutation_id": candidate.get("mutation_id"),
        "target_url": target_url,
        "method": method.upper(),
        "operator": candidate.get("operator"),
        "family": candidate.get("family"),
        "reason": candidate.get("mutation_reason"),
    }, sort_keys=True, ensure_ascii=False, default=str)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]


def plan_from_candidate(candidate: dict[str, Any], priority_hint: int = 0) -> ExecutionPlan | None:
    target = candidate.get("target") or {}
    mutated = candidate.get("mutated_request") or {}
    url = _repair_plan_url(mutated.get("url") or mutated.get("endpoint") or target.get("endpoint"))
    method = (mutated.get("method") or target.get("method") or "GET").upper()
    if not url or not isinstance(url, str):
        return None
    headers = mutated.get("headers") if isinstance(mutated.get("headers"), dict) else {}
    body = mutated.get("body") if "body" in mutated else mutated.get("json")
    if method in CONDITIONAL_METHODS and body in (None, "", {}, []) and not (mutated.get("graphql") or mutated.get("query") or mutated.get("operationName")):
        return None
    execution_policy = candidate.get("execution_policy") if isinstance(candidate.get("execution_policy"), dict) else {}
    proof_requirements = candidate.get("proof_requirements") if isinstance(candidate.get("proof_requirements"), dict) else {}
    stage_gate = _stage_gate_from_candidate(candidate)
    return ExecutionPlan(
        execution_id=stable_execution_id(candidate, url, method),
        mutation_id=str(candidate.get("mutation_id") or ""),
        target_url=url,
        method=method,
        headers={str(k): str(v) for k, v in headers.items()},
        body=body,
        mutation_family=str(candidate.get("family") or "unknown"),
        mutation_reason=str(candidate.get("mutation_reason") or "unknown"),
        expected_signal=str(candidate.get("expected_signal") or "differential_required"),
        required_actor=str(candidate.get("required_actor") or target.get("actor_id") or target.get("role") or "unknown"),
        required_state=str(candidate.get("required_state") or target.get("state_before") or "unknown"),
        safety_profile=str(candidate.get("safety_profile") or execution_policy.get("mode") or "guarded_dry_run"),
        destructive_risk=str(candidate.get("destructive_risk") or "unknown"),
        requires_replay_approval=bool(candidate.get("requires_replay_approval", execution_policy.get("require_replay_approval", True))),
        requires_state_snapshot=bool(candidate.get("requires_state_snapshot", execution_policy.get("require_state_snapshot", True))),
        execution_policy=execution_policy,
        safe_replay_count=max(1, int(candidate.get("safe_replay_count") or proof_requirements.get("minimum_replay_count") or 2)),
        proof_requirements=proof_requirements,
        priority=max(int(candidate.get("priority") or 0), int(priority_hint or 0)),
        source_request_id=str(target.get("request_id") or ""),
        evidence={
            "candidate": {k: candidate.get(k) for k in ("operator", "field_path", "original_preview", "mutated_preview")},
            "target_identity": {k: target.get(k) for k in ("actor_id", "role", "tenant_id", "workspace_id")},
            "execution_policy": execution_policy,
            "proof_requirements": proof_requirements,
            "stage_gate": stage_gate,
            "auth_context": (mutated.get("auth_context") or target.get("auth_context") or {}),
            "auth_binding": (mutated.get("auth_binding") or (candidate.get("evidence") or {}).get("auth_binding") or {}),
            "baseline_request": (target.get("baseline_request") or candidate.get("baseline_request") or {}),
            "source_request_id": mutated.get("source_request_id") or target.get("request_id"),
            "readback_contract": ((candidate.get("evidence") or {}).get("readback_contract") or {}),
            "readback_request": ((candidate.get("evidence") or {}).get("readback_request") or mutated.get("readback_request") or {}),
            "expected_marker": ((candidate.get("evidence") or {}).get("expected_marker") or mutated.get("expected_marker") or ""),
            "diff_strategy": ((candidate.get("evidence") or {}).get("diff_strategy") or mutated.get("diff_strategy") or ""),
            "impact_type": ((candidate.get("evidence") or {}).get("impact_type") or mutated.get("impact_type") or ""),
        },
    )


def now_ts() -> float:
    return time.time()



def _stage_gate_from_candidate(candidate: dict[str, Any]) -> dict[str, Any]:
    evidence = candidate.get("evidence") if isinstance(candidate.get("evidence"), dict) else {}
    gate = evidence.get("stage_gate") if isinstance(evidence.get("stage_gate"), dict) else {}
    if gate:
        return dict(gate)
    mutated = candidate.get("mutated_request") if isinstance(candidate.get("mutated_request"), dict) else {}
    target = candidate.get("target") if isinstance(candidate.get("target"), dict) else {}
    headers = mutated.get("headers") if isinstance(mutated.get("headers"), dict) else {}
    method = str(mutated.get("method") or target.get("method") or "GET").upper()
    url = str(mutated.get("url") or target.get("endpoint") or "")
    requires_identity = method in CONDITIONAL_METHODS or any(x in url.lower() for x in ("/graphql", "/api/", "/admin", "/settings", "/team", "/invites", "/api-tokens", "/shadow"))
    has_identity = _header_lookup(headers, "cookie") or _header_lookup(headers, "authorization")
    reasons: list[str] = []
    if requires_identity and not has_identity:
        reasons.append("NO_AUTH_ENVELOPE")
    return {"stage": "executor_plan", "allowed": not reasons, "kill_reasons": reasons, "has_auth_envelope": bool(has_identity)}


def _header_lookup(headers: dict[str, Any], name: str) -> str:
    wanted = str(name or "").lower().replace("_", "-")
    for key, value in (headers or {}).items():
        if str(key).lower().replace("_", "-") == wanted and value not in (None, ""):
            return str(value)
    return ""
