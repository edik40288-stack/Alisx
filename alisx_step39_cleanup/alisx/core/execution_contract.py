from __future__ import annotations

"""Canonical execution contract for ALIS X.

This is the single vocabulary for things produced by the brain/proof stack and
things that hands/executors may run.  Many modules can still emit threads,
proofs, hypotheses, handles or findings, but before anything reaches hands it
must be normalized through this contract.
"""

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any

from alisx.core.execution_artifacts import classify_executable, get_body, get_method, get_url
from alisx.core.policy_authority import RuntimeDecisionAuthority, runtime_decision_authority


class ArtifactKind(str, Enum):
    REASONING_ARTIFACT = "reasoning_artifact"
    EXECUTABLE_REQUEST = "executable_request"
    PROOF_CONTRACT = "proof_contract"
    FINDING = "finding"
    UNKNOWN = "unknown"


class ExecutionLifecycleState(str, Enum):
    SUSPECT = "SUSPECT"
    READY_TO_EXECUTE = "READY_TO_EXECUTE"
    MATERIALIZED = "MATERIALIZED"
    EXECUTED = "EXECUTED"
    READBACK_VERIFIED = "READBACK_VERIFIED"
    CONFIRMED = "CONFIRMED"
    INCONCLUSIVE = "INCONCLUSIVE"
    BLOCKED = "BLOCKED"


class ContractDecision(str, Enum):
    PASS_TO_HANDS = "PASS_TO_HANDS"
    KEEP_FOR_REASONING = "KEEP_FOR_REASONING"
    NEEDS_MATERIALIZATION = "NEEDS_MATERIALIZATION"
    BLOCK = "BLOCK"


@dataclass(frozen=True)
class CanonicalExecutionContract:
    contract_id: str
    source_module: str
    original_type: str
    artifact_kind: ArtifactKind
    lifecycle_state: ExecutionLifecycleState
    decision: ContractDecision
    method: str = "GET"
    url: str = ""
    role: str = "attacker"
    family: str = "unknown"
    has_body: bool = False
    has_session: bool = False
    executable: bool = False
    reason: str = ""
    policy_decision: dict[str, Any] = field(default_factory=dict)
    materialization: dict[str, Any] = field(default_factory=dict)
    request: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["artifact_kind"] = self.artifact_kind.value
        data["lifecycle_state"] = self.lifecycle_state.value
        data["decision"] = self.decision.value
        return data


def stable_contract_id(item: Any, *, prefix: str = "contract") -> str:
    import hashlib, json
    try:
        blob = json.dumps(item, sort_keys=True, default=str)
    except Exception:
        blob = repr(item)
    return f"{prefix}_{hashlib.sha1(blob.encode('utf-8', 'ignore')).hexdigest()[:16]}"


def _raw_type(item: Any) -> str:
    if isinstance(item, dict):
        for key in ("contract_type", "artifact_kind", "kind", "type", "module", "source", "hand_id"):
            if item.get(key):
                return str(item.get(key))
        return "dict"
    return type(item).__name__


def _family(item: Any) -> str:
    if isinstance(item, dict):
        meta = item.get("meta") if isinstance(item.get("meta"), dict) else {}
        return str(item.get("family") or item.get("hand_id") or item.get("module") or meta.get("raw_family") or "unknown")
    return "unknown"


def _role(item: Any) -> str:
    if isinstance(item, dict):
        req = item.get("request") if isinstance(item.get("request"), dict) else {}
        exe = item.get("executable_request") if isinstance(item.get("executable_request"), dict) else {}
        return str(item.get("role") or req.get("role") or exe.get("role") or item.get("capture_role") or "attacker")
    return str(getattr(item, "role", "attacker") or "attacker")


def _headers(item: Any) -> dict[str, Any]:
    if isinstance(item, dict):
        exe = item.get("executable_request") if isinstance(item.get("executable_request"), dict) else {}
        req = item.get("request") if isinstance(item.get("request"), dict) else {}
        h = item.get("headers") or exe.get("headers") or req.get("headers") or {}
        return dict(h) if isinstance(h, dict) else {}
    return {}


def _body(item: Any) -> Any:
    body = get_body(item)
    if body in (None, "", {}, []) and isinstance(item, dict):
        exe = item.get("executable_request") if isinstance(item.get("executable_request"), dict) else {}
        body = get_body(exe)
    return body


def normalize_execution_contract(
    item: Any,
    *,
    source_module: str = "unknown",
    authority: RuntimeDecisionAuthority | None = None,
    require_body_for_state_change: bool = True,
) -> CanonicalExecutionContract:
    authority = authority or runtime_decision_authority()
    url = get_url(item)
    method = get_method(item)
    body = _body(item)
    headers = _headers(item)
    role = _role(item)
    family = _family(item)
    classification = classify_executable({**(item if isinstance(item, dict) else {}), "target_url": url, "method": method, "body": body}, require_body_for_state_change=require_body_for_state_change)
    has_body = body not in (None, "", {}, [])
    has_session = bool(headers or role)
    policy = authority.decide_execution(
        item if isinstance(item, dict) else None,
        source=source_module,
        classification=classification.reason,
        method=method,
        url=url,
        has_body=has_body,
        has_session=has_session,
        is_reasoning_artifact=classification.reasoning_artifact,
    )

    if classification.executable and not policy.hard_stop:
        # Concrete requests are allowed to reach the canonical hands bus.
        # RuntimeDecisionAuthority/SafetyGate still own whether they execute,
        # block, or stay read-safe.  Do not convert normal-mode active requests
        # into materialization errors before SafetyGate can give a true
        # BLOCKED_BY_SAFETY decision.
        kind = ArtifactKind.EXECUTABLE_REQUEST
        decision = ContractDecision.PASS_TO_HANDS
        state = ExecutionLifecycleState.READY_TO_EXECUTE
        executable = True
    elif classification.reasoning_artifact:
        kind = ArtifactKind.REASONING_ARTIFACT
        decision = ContractDecision.KEEP_FOR_REASONING
        state = ExecutionLifecycleState.SUSPECT
        executable = False
    elif policy.action.value == "NEEDS_MATERIALIZATION" or classification.reason in {"missing_body_for_stateful_method", "scheme_missing_or_non_executable", "missing_url"}:
        kind = ArtifactKind.PROOF_CONTRACT
        decision = ContractDecision.NEEDS_MATERIALIZATION
        state = ExecutionLifecycleState.INCONCLUSIVE
        executable = False
    else:
        kind = ArtifactKind.UNKNOWN
        decision = ContractDecision.BLOCK if policy.hard_stop else ContractDecision.NEEDS_MATERIALIZATION
        state = ExecutionLifecycleState.BLOCKED if policy.hard_stop else ExecutionLifecycleState.INCONCLUSIVE
        executable = False

    request = {
        "method": method,
        "url": url,
        "headers": headers,
        "body": None if method in {"GET", "HEAD", "OPTIONS"} else body,
        "role": role,
        "family": family,
        "source_module": source_module,
    }
    materialization = {
        "classification": classification.to_dict(),
        "has_body": has_body,
        "has_headers": bool(headers),
        "has_session_hint": has_session,
        "request_materialized": bool(executable),
        "needs_materialization": decision == ContractDecision.NEEDS_MATERIALIZATION,
    }
    return CanonicalExecutionContract(
        contract_id=stable_contract_id({"source": source_module, "method": method, "url": url, "body": body, "role": role}),
        source_module=source_module,
        original_type=_raw_type(item),
        artifact_kind=kind,
        lifecycle_state=state,
        decision=decision,
        method=method,
        url=url,
        role=role,
        family=family,
        has_body=has_body,
        has_session=has_session,
        executable=executable,
        reason=classification.reason,
        policy_decision=policy.to_dict(),
        materialization=materialization,
        request=request,
    )


def stamp_contract(item: dict[str, Any], *, source_module: str) -> dict[str, Any]:
    contract = normalize_execution_contract(item, source_module=source_module)
    out = dict(item)
    meta = dict(out.get("meta") or {})
    meta["execution_contract"] = contract.to_dict()
    meta["artifact_kind"] = contract.artifact_kind.value
    meta["execution_lifecycle_state"] = contract.lifecycle_state.value
    meta["execution_contract_decision"] = contract.decision.value
    meta["single_execution_contract"] = True
    out["meta"] = meta
    if contract.executable:
        out.setdefault("executable_request", contract.request)
    return out


def is_pass_to_hands(item: Any, *, source_module: str = "unknown") -> bool:
    return normalize_execution_contract(item, source_module=source_module).decision == ContractDecision.PASS_TO_HANDS
