from __future__ import annotations

"""Canonical Mutation Engine data model.

This package owns mutation planning only. It does not execute HTTP traffic.
Existing guarded executors/task runners may consume these plans after policy,
authorization, state snapshot, and proof gates approve them. Do not recreate
parameter, JSON-shape, sequence, header, timing or budget planning elsewhere.
"""

from dataclasses import asdict, dataclass, field
from typing import Any
import hashlib
import json
import time
from alisx.nexus.env_policy import lab_max_power_enabled

SAFE_PROFILE = "plan_only_guarded"




@dataclass(slots=True)
class MutationExecutionPolicy:
    mode: str = "guarded_dry_run"
    allowed_methods: list[str] = field(default_factory=lambda: ["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"])
    allow_state_changing: bool = False
    require_scope_approval: bool = True
    require_replay_approval: bool = True
    require_state_snapshot: bool = True
    require_cross_account: bool = True
    max_attempts: int = 1
    max_parallelism: int = 1
    destructive_allowed: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class ProofRequirements:
    baseline_required: bool = True
    mutation_required: bool = True
    observed_difference_required: bool = True
    state_impact_required: bool = True
    replay_proof_required: bool = True
    cross_account_required: bool = True
    minimum_replay_count: int = 2
    required_evidence: list[str] = field(default_factory=lambda: [
        "baseline",
        "mutation",
        "observed_difference",
        "state_impact",
        "replay_proof",
    ])

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class MutationTarget:
    request_id: str
    source: str
    endpoint: str
    method: str
    role: str
    actor_id: str = ""
    tenant_id: str = ""
    workspace_id: str = ""
    status: int | None = None
    action_type: str = "unknown"
    object_refs: list[str] = field(default_factory=list)
    state_before: str = "unknown"
    state_after: str = "unknown"
    body_shape: str = "none"
    # Canonical source request snapshot.  Mutators must preserve this envelope;
    # executor/replay must not recover auth by guessing later.
    baseline_request: dict[str, Any] = field(default_factory=dict)
    auth_context: dict[str, Any] = field(default_factory=dict)
    quality_flags: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class MutationCandidate:
    mutation_id: str
    family: str
    operator: str
    mutation_reason: str
    target: MutationTarget
    field_path: str = ""
    original_preview: str = ""
    mutated_preview: str = ""
    mutated_request: dict[str, Any] = field(default_factory=dict)
    expected_signal: str = "differential_required"
    execution_policy: MutationExecutionPolicy = field(default_factory=MutationExecutionPolicy)
    required_actor: str = ""
    required_state: str = ""
    safe_replay_count: int = 2
    proof_requirements: ProofRequirements = field(default_factory=ProofRequirements)
    safety_profile: str = SAFE_PROFILE
    requires_state_snapshot: bool = True
    requires_replay_approval: bool = True
    destructive_risk: str = "unknown"
    priority: int = 0
    evidence: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.required_actor:
            self.required_actor = self.target.actor_id or self.target.role or "unknown"
        if not self.required_state:
            self.required_state = self.target.state_before or "unknown"
        self.safe_replay_count = max(1, int(self.safe_replay_count or 1))
        # Keep legacy booleans synchronized with the richer policy object so
        # downstream layers have exactly one semantic source of truth.
        self.requires_state_snapshot = bool(self.execution_policy.require_state_snapshot)
        self.requires_replay_approval = bool(self.execution_policy.require_replay_approval)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class MutationBudget:
    max_candidates: int = 250
    max_per_endpoint: int = 12
    max_per_family: int = 80
    allow_timing: bool = True
    allow_sequence: bool = True
    allow_header: bool = True
    allow_structure: bool = True
    allow_parameter: bool = True
    dry_run_only: bool = True

    def __post_init__(self) -> None:
        if lab_max_power_enabled():
            self.dry_run_only = False
            self.max_candidates = max(self.max_candidates, 1000)
            self.max_per_endpoint = max(self.max_per_endpoint, 50)
            self.max_per_family = max(self.max_per_family, 200)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class MutationEngineResult:
    generated_at: float
    request_count: int
    candidate_count: int
    targets: list[MutationTarget]
    candidates: list[MutationCandidate]
    budget: MutationBudget
    family_counts: dict[str, int]
    next_best_actions: list[str]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def execution_policy_for(family: str, target: MutationTarget, operator: str = "") -> MutationExecutionPolicy:
    method = (target.method or "GET").upper()
    state_changing = method not in {"GET", "HEAD", "OPTIONS"} or family in {"sequence", "timing"}
    max_parallelism = 1
    if family == "timing":
        max_parallelism = 2 if "double" in operator else 5 if "burst" in operator else 1
    return MutationExecutionPolicy(
        mode="guarded_experiment",
        allowed_methods=[method] if method else ["GET"],
        allow_state_changing=state_changing,
        require_scope_approval=True,
        require_replay_approval=True,
        require_state_snapshot=True,
        require_cross_account=True,
        max_attempts=1,
        max_parallelism=max_parallelism,
        destructive_allowed=False,
    )


def proof_requirements_for(family: str, reason: str = "") -> ProofRequirements:
    required = ["baseline", "mutation", "observed_difference", "state_impact", "replay_proof"]
    if family in {"parameter", "structure", "sequence", "timing"} or "ownership" in reason or "role" in reason:
        required.append("cross_account_confirmation")
    return ProofRequirements(
        baseline_required=True,
        mutation_required=True,
        observed_difference_required=True,
        state_impact_required=True,
        replay_proof_required=True,
        cross_account_required="cross_account_confirmation" in required,
        minimum_replay_count=2,
        required_evidence=list(dict.fromkeys(required)),
    )


def enrich_candidate_contract(candidate: MutationCandidate) -> MutationCandidate:
    candidate.execution_policy = execution_policy_for(candidate.family, candidate.target, candidate.operator)
    candidate.proof_requirements = proof_requirements_for(candidate.family, candidate.mutation_reason)
    candidate.required_actor = candidate.target.actor_id or candidate.target.role or "unknown"
    candidate.required_state = candidate.target.state_before or "unknown"
    candidate.safe_replay_count = max(candidate.safe_replay_count, candidate.proof_requirements.minimum_replay_count)
    candidate.requires_state_snapshot = candidate.execution_policy.require_state_snapshot
    candidate.requires_replay_approval = candidate.execution_policy.require_replay_approval
    _attach_readback_contract(candidate)
    _bind_baseline_envelope(candidate)
    return candidate


def stable_mutation_id(target: MutationTarget, family: str, operator: str, field_path: str, reason: str) -> str:
    raw = json.dumps({
        "request_id": target.request_id,
        "endpoint": target.endpoint,
        "method": target.method,
        "family": family,
        "operator": operator,
        "field_path": field_path,
        "reason": reason,
    }, sort_keys=True, ensure_ascii=False, default=str)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]


def preview(value: Any, limit: int = 160) -> str:
    try:
        s = json.dumps(value, ensure_ascii=False, sort_keys=True, default=str)
    except Exception:
        s = str(value)
    return s if len(s) <= limit else s[:limit] + "…"


def empty_result(request_count: int = 0) -> MutationEngineResult:
    budget = MutationBudget()
    return MutationEngineResult(
        generated_at=time.time(),
        request_count=request_count,
        candidate_count=0,
        targets=[],
        candidates=[],
        budget=budget,
        family_counts={},
        next_best_actions=[
            "Feed Workflow State Machine output into Mutation Engine before generating deep mutation plans.",
            "Keep execution in guarded proof/replay layers; Mutation Engine is the single planning owner.",
        ],
    )


# ---- Readback/proof executability contract ---------------------------------
# Step 9: high-priority mutations must be proof-oriented.  A P0/P1 candidate
# without a readback path can still remain a hypothesis, but it must not be
# presented to executor/replay/proof as proof-executable.
_HIGH_PRIORITY_READBACK_THRESHOLD = 86


def _attach_readback_contract(candidate: MutationCandidate) -> None:
    evidence = candidate.evidence if isinstance(candidate.evidence, dict) else {}
    explicit_contract = "readback_contract" in evidence and isinstance(evidence.get("readback_contract"), dict)
    existing = evidence.get("readback_contract") if explicit_contract else {}
    if explicit_contract and not existing.get("readback_request"):
        # Explicit empty contract means a previous planner already determined
        # that no safe readback exists.  Do not fabricate one here.
        contract = {
            **existing,
            "status": "NOT_EXECUTABLE_FOR_PROOF" if _is_high_priority(candidate) else "HYPOTHESIS_ONLY",
            "reason": "missing_readback_request",
        }
    else:
        request = (existing.get("readback_request") if existing else None) or evidence.get("readback_request") or _readback_from_kb_plan(evidence) or _derive_readback_request(candidate)
        expected_marker = existing.get("expected_marker") or evidence.get("expected_marker") or _derive_expected_marker(candidate)
        diff_strategy = existing.get("diff_strategy") or evidence.get("diff_strategy") or _derive_diff_strategy(candidate)
        impact_type = existing.get("impact_type") or evidence.get("impact_type") or _derive_impact_type(candidate)
        missing = []
        if not _valid_readback_request(request):
            missing.append("readback_request")
        if not expected_marker:
            missing.append("expected_marker")
        if not diff_strategy:
            missing.append("diff_strategy")
        if not impact_type:
            missing.append("impact_type")
        status = "PROOF_EXECUTABLE"
        reason = "readback_contract_ready"
        if missing and _is_high_priority(candidate):
            status = "NOT_EXECUTABLE_FOR_PROOF"
            reason = "missing_" + ",".join(missing)
        elif missing:
            status = "HYPOTHESIS_ONLY"
            reason = "missing_" + ",".join(missing)
        contract = {
            "status": status,
            "reason": reason,
            "readback_request": request if _valid_readback_request(request) else {},
            "expected_marker": expected_marker,
            "diff_strategy": diff_strategy,
            "impact_type": impact_type,
            "required_for_priority": "P0/P1" if _is_high_priority(candidate) else "optional_until_promoted",
        }
    evidence["readback_contract"] = contract
    evidence["readback_request"] = contract.get("readback_request") or {}
    evidence["expected_marker"] = contract.get("expected_marker") or ""
    evidence["diff_strategy"] = contract.get("diff_strategy") or ""
    evidence["impact_type"] = contract.get("impact_type") or ""
    candidate.evidence = evidence
    candidate.mutated_request.setdefault("readback_request", evidence["readback_request"])
    candidate.mutated_request.setdefault("expected_marker", evidence["expected_marker"])
    candidate.mutated_request.setdefault("diff_strategy", evidence["diff_strategy"])
    candidate.mutated_request.setdefault("impact_type", evidence["impact_type"])


def _readback_from_kb_plan(evidence: dict[str, Any]) -> dict[str, Any]:
    plan = evidence.get("readback_plan") if isinstance(evidence.get("readback_plan"), dict) else {}
    pref = plan.get("preferred_request") if isinstance(plan.get("preferred_request"), dict) else {}
    return pref if _valid_readback_request(pref) else {}


def _derive_readback_request(candidate: MutationCandidate) -> dict[str, Any]:
    target = candidate.target
    url = str(target.endpoint or (candidate.mutated_request or {}).get("url") or "")
    if not url:
        return {}
    method = str(target.method or (candidate.mutated_request or {}).get("method") or "GET").upper()
    if method in {"GET", "HEAD", "OPTIONS"}:
        return {"method": "GET", "url": url, "source": "same_route_safe_readback"}
    return {"method": "GET", "url": _strip_query_for_readback(url), "source": "derived_from_mutation_target"}


def _derive_expected_marker(candidate: MutationCandidate) -> str:
    evidence = candidate.evidence if isinstance(candidate.evidence, dict) else {}
    if evidence.get("expected_impact"):
        return str(evidence.get("expected_impact"))
    low = f"{candidate.family} {candidate.operator} {candidate.mutation_reason} {candidate.expected_signal}".lower()
    if any(x in low for x in ("tenant", "workspace")):
        return "foreign tenant/workspace marker"
    if any(x in low for x in ("graphql", "secret", "private")):
        return "private field or secret marker"
    if any(x in low for x in ("role", "admin", "permission", "capability")):
        return "forbidden role/capability state"
    if any(x in low for x in ("state", "workflow", "approve", "revoke", "submit")):
        return "forbidden state transition marker"
    if any(x in low for x in ("ownership", "idor", "bola", "foreign")):
        return "foreign object ownership marker"
    return "observable before/after differential marker"


def _derive_diff_strategy(candidate: MutationCandidate) -> str:
    evidence = candidate.evidence if isinstance(candidate.evidence, dict) else {}
    plan = evidence.get("readback_plan") if isinstance(evidence.get("readback_plan"), dict) else {}
    strategy = plan.get("strategy") if isinstance(plan.get("strategy"), str) else ""
    if strategy:
        return strategy
    low = f"{candidate.family} {candidate.mutation_reason}".lower()
    if any(x in low for x in ("state", "workflow", "race", "sequence", "timing")):
        return "before_after_state_diff"
    return "attacker_victim_response_diff"


def _derive_impact_type(candidate: MutationCandidate) -> str:
    evidence = candidate.evidence if isinstance(candidate.evidence, dict) else {}
    if evidence.get("expected_impact"):
        return str(evidence.get("expected_impact"))
    mapping = {
        "parameter": "authorization_boundary_or_object_access",
        "structure": "mass_assignment_or_parser_boundary",
        "sequence": "workflow_state_bypass",
        "timing": "race_or_state_window",
        "header": "trust_boundary_or_parser_differential",
        "knowledge_graphql": "graphql_authorization_bypass",
        "knowledge_object": "object_ownership_boundary",
        "knowledge_role": "role_capability_boundary",
        "knowledge_state": "workflow_state_boundary",
        "knowledge_tenant": "tenant_isolation_boundary",
    }
    return mapping.get(candidate.family, "security_boundary_or_state_effect")


def _is_high_priority(candidate: MutationCandidate) -> bool:
    return int(candidate.priority or 0) >= _HIGH_PRIORITY_READBACK_THRESHOLD


def _valid_readback_request(value: Any) -> bool:
    return isinstance(value, dict) and bool(value.get("url")) and str(value.get("method") or "GET").upper() in {"GET", "HEAD", "OPTIONS", "POST"}


def _strip_query_for_readback(url: str) -> str:
    return str(url or "").split("?", 1)[0]

# ---- Canonical mutation runtime contract ---------------------------------
# This intentionally lives in the existing mutation-plan model.  It is not a
# second auth layer; it makes every MutationCandidate carry the exact captured
# request context that later executor/replay/proof stages already expect.
_AUTH_HEADER_NAMES = {
    "cookie", "authorization", "x-csrf-token", "x-xsrf-token", "csrf-token",
    "x-tenant-ctx", "tenant-ctx", "x-remember-hint", "remember-hint",
}
_PROTECTED_HINTS = (
    "/graphql", "/admin", "/api/", "/settings", "/team", "/invites",
    "/api-tokens", "/shadow", "/billing", "/workspace", "/tenant",
)
_BAD_BASELINE_STATUSES = {401, 403}


def _bind_baseline_envelope(candidate: MutationCandidate) -> None:
    target = candidate.target
    baseline = dict(target.baseline_request or {})
    mutated = dict(candidate.mutated_request or {})
    headers = dict(mutated.get("headers") or {})
    baseline_headers = dict(baseline.get("headers") or {})

    # Preserve mutation-specific header changes, but never lose captured auth /
    # tenant / csrf context.  Mutation operators may override non-auth headers.
    for key, value in baseline_headers.items():
        if _norm_header(key) in _AUTH_HEADER_NAMES and value not in (None, ""):
            headers.setdefault(str(key), value)
    if not headers and baseline_headers:
        headers = baseline_headers

    mutated.setdefault("method", target.method)
    mutated.setdefault("url", target.endpoint)
    if "body" not in mutated and "body" in baseline:
        mutated["body"] = baseline.get("body")
    mutated["headers"] = headers
    if target.auth_context:
        mutated["auth_context"] = dict(target.auth_context)
    mutated["source_request_id"] = target.request_id
    mutated["required_actor"] = candidate.required_actor
    mutated["baseline_status"] = target.status
    binding = _auth_binding(candidate, headers)
    mutated["auth_binding"] = binding
    candidate.evidence.setdefault("auth_binding", binding)
    candidate.mutated_request = mutated

    gate = _mutation_stage_gate(candidate)
    candidate.evidence.setdefault("stage_gate", gate)
    if not gate.get("allowed", False):
        candidate.evidence.setdefault("kill_reasons", list(gate.get("kill_reasons") or []))
        candidate.safety_profile = "blocked_before_executor"


def _mutation_stage_gate(candidate: MutationCandidate) -> dict[str, Any]:
    target = candidate.target
    mutated = candidate.mutated_request or {}
    headers = mutated.get("headers") if isinstance(mutated.get("headers"), dict) else {}
    method = str(mutated.get("method") or target.method or "GET").upper()
    url = str(mutated.get("url") or target.endpoint or "")
    reasons: list[str] = []
    multipart_reason = _multipart_safety_reason(target.baseline_request or {}, mutated)
    if multipart_reason:
        reasons.append(multipart_reason)
    status = _as_int(target.status)
    if status in _BAD_BASELINE_STATUSES:
        reasons.append("BASELINE_NOT_SUCCESSFUL")
    if not target.baseline_request:
        reasons.append("NO_BASELINE_REQUEST")
    if _requires_auth(method, url, candidate.family) and not _has_auth_context(headers, target.auth_context):
        reasons.append("NO_AUTH_ENVELOPE")
    role = str(target.role or candidate.required_actor or "").lower()
    cookie = _header_lookup(headers, "cookie")
    mismatch = _actor_cookie_mismatch(role, cookie, target.auth_context)
    if mismatch:
        reasons.append("ACTOR_COOKIE_MISMATCH")
    if _requires_auth(method, url, candidate.family) and not _auth_binding(candidate, headers).get("binding_id"):
        reasons.append("NO_AUTH_BINDING")
    if method in {"POST", "PUT", "PATCH"} and _looks_graphql(url, mutated) and mutated.get("body") in (None, "", {}, []):
        reasons.append("BODY_LOST_IN_EXECUTABLE_STAGE")
    readback_contract = (candidate.evidence or {}).get("readback_contract") if isinstance(candidate.evidence, dict) else {}
    if _is_high_priority(candidate) and isinstance(readback_contract, dict) and readback_contract.get("status") == "NOT_EXECUTABLE_FOR_PROOF":
        reasons.append("NOT_EXECUTABLE_FOR_PROOF")
    return {
        "stage": "mutation_engine",
        "allowed": not reasons,
        "kill_reasons": list(dict.fromkeys(reasons)),
        "source_request_id": target.request_id,
        "required_actor": candidate.required_actor,
        "baseline_status": target.status,
        "has_auth_envelope": _has_auth_context(headers, target.auth_context),
        "body_safety": _body_safety_summary(target.baseline_request or {}, mutated),
        "readback_contract": (candidate.evidence or {}).get("readback_contract") if isinstance(candidate.evidence, dict) else {},
    }


def _multipart_safety_reason(baseline: dict[str, Any], mutated: dict[str, Any]) -> str:
    """Reject malformed multipart/form-data mutations before executor.

    Multipart bodies are a coupled pair: Content-Type boundary must match the raw
    body delimiter.  The old pipeline sometimes changed headers/body independently,
    which produced server errors like ``Expected boundary character ...``.  This
    gate keeps multipart candidates as evidence/hypotheses unless the body/header
    pair is preserved exactly or rebuilt by a multipart-aware builder.
    """
    base_headers = baseline.get("headers") if isinstance(baseline.get("headers"), dict) else {}
    mut_headers = mutated.get("headers") if isinstance(mutated.get("headers"), dict) else {}
    base_ct = _header_lookup(base_headers, "content-type")
    mut_ct = _header_lookup(mut_headers, "content-type")
    if "multipart/form-data" not in (base_ct or mut_ct).lower():
        return ""
    base_body = baseline.get("body")
    mut_body = mutated.get("body")
    if mut_body is not base_body and mut_body != base_body:
        return "UNSAFE_MULTIPART_BODY_MUTATION"
    base_boundary = _boundary_from_content_type(base_ct)
    mut_boundary = _boundary_from_content_type(mut_ct)
    if base_boundary and mut_boundary and base_boundary != mut_boundary:
        return "MULTIPART_BOUNDARY_MISMATCH"
    if mut_boundary and isinstance(mut_body, str) and f"--{mut_boundary}" not in mut_body:
        return "MULTIPART_BOUNDARY_NOT_IN_BODY"
    return ""


def _body_safety_summary(baseline: dict[str, Any], mutated: dict[str, Any]) -> dict[str, Any]:
    base_headers = baseline.get("headers") if isinstance(baseline.get("headers"), dict) else {}
    mut_headers = mutated.get("headers") if isinstance(mutated.get("headers"), dict) else {}
    return {
        "baseline_content_type": _header_lookup(base_headers, "content-type"),
        "mutated_content_type": _header_lookup(mut_headers, "content-type"),
        "multipart_reason": _multipart_safety_reason(baseline, mutated),
    }


def _boundary_from_content_type(value: str) -> str:
    low = str(value or "")
    for part in low.split(";"):
        if "boundary=" in part.lower():
            return part.split("=", 1)[1].strip().strip('"')
    return ""


def _auth_binding(candidate: MutationCandidate, headers: dict[str, Any]) -> dict[str, Any]:
    target = candidate.target
    auth_context = dict(target.auth_context or {})
    cookie = _header_lookup(headers, "cookie")
    authorization = _header_lookup(headers, "authorization")
    csrf = _header_lookup(headers, "x-csrf-token") or _header_lookup(headers, "x-xsrf-token") or _header_lookup(headers, "csrf-token")
    tenant = str(target.tenant_id or auth_context.get("tenant_id") or _header_lookup(headers, "x-tenant-ctx") or _header_lookup(headers, "tenant-ctx") or "")
    actor = str(target.actor_id or candidate.required_actor or auth_context.get("actor_id") or target.role or "")
    role = str(target.role or auth_context.get("role") or candidate.required_actor or "")
    material = {
        "source_request_id": target.request_id,
        "actor": actor,
        "role": role,
        "tenant_id": tenant,
        "workspace_id": str(target.workspace_id or auth_context.get("workspace_id") or ""),
        "cookie_hash": _hash_secret(cookie),
        "authorization_hash": _hash_secret(authorization),
        "csrf_hash": _hash_secret(csrf),
    }
    has_auth = bool(cookie or authorization or auth_context.get("has_cookie") or auth_context.get("has_authorization"))
    binding_id = hashlib.sha256(json.dumps(material, sort_keys=True, default=str).encode("utf-8")).hexdigest()[:24] if has_auth and target.request_id else ""
    return {
        "binding_id": binding_id,
        **material,
        "has_cookie": bool(cookie or auth_context.get("has_cookie")),
        "has_authorization": bool(authorization or auth_context.get("has_authorization")),
        "has_csrf": bool(csrf or auth_context.get("has_csrf")),
        "status": target.status,
    }


def _hash_secret(value: Any) -> str:
    value = str(value or "")
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:16] if value else ""


def _actor_cookie_mismatch(role: str, cookie: str, auth_context: dict[str, Any] | None = None) -> bool:
    """Return True only when the captured context explicitly disagrees.

    Older code guessed by searching the word attacker/victim inside the cookie.
    That created false mismatches because real session cookies are opaque.  The
    authoritative identity is request_id/profile/auth_context, not cookie text.
    """
    auth_context = auth_context or {}
    role = str(role or "").lower()
    ctx_role = str(auth_context.get("role") or "").lower()
    if role in {"attacker", "victim"} and ctx_role in {"attacker", "victim"} and role != ctx_role:
        return True
    marker = str(auth_context.get("actor_marker") or auth_context.get("account_marker") or "").lower()
    if role in {"attacker", "victim"} and marker in {"attacker", "victim"} and role != marker:
        return True
    return False


def _requires_auth(method: str, url: str, family: str = "") -> bool:
    method = str(method or "GET").upper()
    low = str(url or "").lower()
    return method in {"POST", "PUT", "PATCH", "DELETE"} or any(h in low for h in _PROTECTED_HINTS) or str(family) in {"graphql", "sequence", "timing"}


def _has_auth_context(headers: dict[str, Any], auth_context: dict[str, Any] | None = None) -> bool:
    auth_context = auth_context or {}
    return bool(
        _header_lookup(headers, "cookie")
        or _header_lookup(headers, "authorization")
        or auth_context.get("has_cookie")
        or auth_context.get("has_authorization")
    )


def _looks_graphql(url: str, req: dict[str, Any]) -> bool:
    return "graphql" in str(url or "").lower() or bool(req.get("query") or req.get("operationName") or (isinstance(req.get("body"), dict) and ("query" in req.get("body", {}) or "operationName" in req.get("body", {}))))


def _header_lookup(headers: dict[str, Any], name: str) -> str:
    wanted = _norm_header(name)
    for key, value in (headers or {}).items():
        if _norm_header(key) == wanted and value not in (None, ""):
            return str(value)
    return ""


def _norm_header(name: Any) -> str:
    return str(name or "").lower().replace("_", "-")


def _as_int(value: Any) -> int | None:
    try:
        if value is not None and value != "":
            return int(value)
    except Exception:
        return None
    return None
