from __future__ import annotations

"""Single runtime decision authority for ALIS X.

This module is the canonical owner for ALLOW / STOP / SAFE / BOUNDARY / CONFIRMED
semantics.  Other modules may still produce signals and plans, but they must not
invent their own terminal policy.  The contract is deliberately small so legacy
modules can call it without importing executor or decision-engine internals.
"""

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any

from alisx.core.decision_contract import FinalStatus
from alisx.core.env_policy import lab_max_power_enabled, runtime_policy
from alisx.core.execution_artifacts import is_reasoning_artifact_url


class PolicyMode(str, Enum):
    NORMAL = "NORMAL"
    MAX_POWER = "MAX_POWER"


class PolicyAction(str, Enum):
    EXECUTE_TO_IMPACT = "EXECUTE_TO_IMPACT"
    READ_SAFE = "READ_SAFE"
    REPORT_ONLY = "REPORT_ONLY"
    BLOCKED = "BLOCKED"
    NEEDS_MATERIALIZATION = "NEEDS_MATERIALIZATION"
    INCONCLUSIVE = "INCONCLUSIVE"


class PolicyReason(str, Enum):
    MAX_POWER_EXECUTE = "max_power_execute_to_impact"
    NORMAL_SAFE_BOUNDARY = "normal_safe_boundary"
    OUT_OF_SCOPE = "out_of_scope"
    MISSING_EXECUTABLE_REQUEST = "missing_executable_request"
    MISSING_BODY_FOR_MUTATION = "missing_body_for_stateful_method"
    MISSING_SESSION_OR_ACTOR = "missing_session_or_actor"
    CONFIRMED_REQUIRES_EXECUTION = "confirmed_requires_execution"
    CONFIRMED_REQUIRES_READBACK = "confirmed_requires_readback"
    CONFIRMED_REQUIRES_EVIDENCE = "confirmed_requires_evidence"


ACTIVE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


@dataclass(frozen=True)
class RuntimePolicyDecision:
    allowed: bool
    action: PolicyAction
    mode: PolicyMode
    status: FinalStatus
    reason: str
    hard_stop: bool = False
    report_only: bool = False
    execute_to_impact: bool = False
    allow_mutation: bool = False
    allow_boundary_crossing: bool = False
    checks: dict[str, Any] = field(default_factory=dict)
    authority: str = "alisx.core.policy_authority.RuntimeDecisionAuthority"

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["action"] = self.action.value
        data["mode"] = self.mode.value
        data["status"] = self.status.value
        return data


class RuntimeDecisionAuthority:
    """One place that owns runtime policy semantics.

    MAX_POWER means: inside the authorized target scope, do not convert boundary,
    guided, read-safe, or report-only language into an execution stop.  It does
    not mean: ignore missing URL/body/session or out-of-scope targets.
    """

    def __init__(self) -> None:
        self.max_power = lab_max_power_enabled()
        self.policy = runtime_policy()
        self.mode = PolicyMode.MAX_POWER if self.max_power else PolicyMode.NORMAL

    def decide_execution(
        self,
        request: Any | None = None,
        *,
        source: str = "unknown",
        scope_allowed: bool = True,
        scope_reason: str = "in_scope",
        classification: str = "unknown",
        method: str | None = None,
        url: str | None = None,
        has_body: bool | None = None,
        has_session: bool | None = None,
        is_reasoning_artifact: bool | None = None,
    ) -> RuntimePolicyDecision:
        method = (method or _value(request, "method") or "GET").upper()
        url = str(url or _value(request, "url") or _value(request, "target_url") or _value(request, "endpoint") or "")
        body = _value(request, "body") if _value(request, "body") is not None else _value(request, "json")
        if has_body is None:
            has_body = body not in (None, "", {}, [])
        if has_session is None:
            has_session = bool(_value(request, "session") or _value(request, "cookies") or _value(request, "headers") or _value(request, "role") or _value(request, "capture_role"))
        if is_reasoning_artifact is None:
            is_reasoning_artifact = _looks_like_reasoning_artifact(url)
        checks = {
            "source": source,
            "mode": self.mode.value,
            "max_power": self.max_power,
            "method": method,
            "url": url,
            "scope_allowed": scope_allowed,
            "scope_reason": scope_reason,
            "classification": str(classification or "unknown"),
            "has_body": bool(has_body),
            "has_session": bool(has_session),
            "reasoning_artifact": bool(is_reasoning_artifact),
            "single_policy_owner": True,
        }
        if not scope_allowed:
            return RuntimePolicyDecision(False, PolicyAction.BLOCKED, self.mode, FinalStatus.BLOCKED_BY_SCOPE, scope_reason or PolicyReason.OUT_OF_SCOPE.value, hard_stop=True, checks=checks)
        if is_reasoning_artifact:
            return RuntimePolicyDecision(False, PolicyAction.NEEDS_MATERIALIZATION, self.mode, FinalStatus.INCONCLUSIVE, PolicyReason.MISSING_EXECUTABLE_REQUEST.value, hard_stop=False, report_only=False, checks=checks)
        if not url:
            return RuntimePolicyDecision(False, PolicyAction.NEEDS_MATERIALIZATION, self.mode, FinalStatus.INCONCLUSIVE, PolicyReason.MISSING_EXECUTABLE_REQUEST.value, hard_stop=False, report_only=False, checks=checks)
        if method in ACTIVE_METHODS and not has_body:
            return RuntimePolicyDecision(False, PolicyAction.NEEDS_MATERIALIZATION, self.mode, FinalStatus.INCONCLUSIVE, PolicyReason.MISSING_BODY_FOR_MUTATION.value, hard_stop=False, checks=checks)
        if self.max_power:
            return RuntimePolicyDecision(True, PolicyAction.EXECUTE_TO_IMPACT, self.mode, FinalStatus.INCONCLUSIVE, PolicyReason.MAX_POWER_EXECUTE.value, execute_to_impact=True, allow_mutation=True, allow_boundary_crossing=True, checks=checks)
        if method in ACTIVE_METHODS:
            return RuntimePolicyDecision(False, PolicyAction.READ_SAFE, self.mode, FinalStatus.INCONCLUSIVE, PolicyReason.NORMAL_SAFE_BOUNDARY.value, hard_stop=False, report_only=True, checks=checks)
        return RuntimePolicyDecision(True, PolicyAction.READ_SAFE, self.mode, FinalStatus.INCONCLUSIVE, "normal_read_safe_allowed", checks=checks)

    def decide_boundary_plan(self, *, family: str = "business_logic", source: str = "boundary_ladder") -> RuntimePolicyDecision:
        if self.max_power:
            return RuntimePolicyDecision(True, PolicyAction.EXECUTE_TO_IMPACT, self.mode, FinalStatus.INCONCLUSIVE, PolicyReason.MAX_POWER_EXECUTE.value, execute_to_impact=True, allow_mutation=True, allow_boundary_crossing=True, checks={"source": source, "family": family, "single_policy_owner": True})
        return RuntimePolicyDecision(True, PolicyAction.REPORT_ONLY, self.mode, FinalStatus.INCONCLUSIVE, PolicyReason.NORMAL_SAFE_BOUNDARY.value, report_only=True, checks={"source": source, "family": family, "single_policy_owner": True})

    def decide_final_confirmation(
        self,
        *,
        executed: bool,
        evidence_refs: bool,
        impact: bool,
        readback: bool | None = None,
        live_execution_observed: bool | None = None,
        source: str = "decision_engine",
    ) -> RuntimePolicyDecision:
        checks = {
            "source": source,
            "executed": bool(executed),
            "evidence_refs": bool(evidence_refs),
            "impact": bool(impact),
            "readback": None if readback is None else bool(readback),
            "live_execution_observed": None if live_execution_observed is None else bool(live_execution_observed),
            "single_policy_owner": True,
        }
        if not executed:
            return RuntimePolicyDecision(False, PolicyAction.INCONCLUSIVE, self.mode, FinalStatus.INCONCLUSIVE, PolicyReason.CONFIRMED_REQUIRES_EXECUTION.value, checks=checks)
        if not evidence_refs:
            return RuntimePolicyDecision(False, PolicyAction.INCONCLUSIVE, self.mode, FinalStatus.INCONCLUSIVE, PolicyReason.CONFIRMED_REQUIRES_EVIDENCE.value, checks=checks)
        if not impact:
            return RuntimePolicyDecision(False, PolicyAction.INCONCLUSIVE, self.mode, FinalStatus.INCONCLUSIVE, "confirmed_requires_impact", checks=checks)
        # Final CONFIRMED is a *hands-backed* verdict.  The brain/proof layers may
        # produce READY/INCONCLUSIVE signals, but confirmed impact requires a live
        # executed attempt and an observed readback/impact check.  ``None`` used to
        # behave like "unknown but acceptable"; that allowed confirmed>0 with
        # executed=0.  Treat unknown as missing.
        if live_execution_observed is not True:
            return RuntimePolicyDecision(False, PolicyAction.INCONCLUSIVE, self.mode, FinalStatus.INCONCLUSIVE, "confirmed_requires_live_execution", checks=checks)
        if readback is not True:
            return RuntimePolicyDecision(False, PolicyAction.INCONCLUSIVE, self.mode, FinalStatus.INCONCLUSIVE, PolicyReason.CONFIRMED_REQUIRES_READBACK.value, checks=checks)
        return RuntimePolicyDecision(True, PolicyAction.EXECUTE_TO_IMPACT if self.max_power else PolicyAction.READ_SAFE, self.mode, FinalStatus.CONFIRMED, "confirmed_allowed_by_canonical_policy", checks=checks)


def runtime_decision_authority() -> RuntimeDecisionAuthority:
    return RuntimeDecisionAuthority()


def _value(request: Any, key: str) -> Any:
    if isinstance(request, dict):
        return request.get(key)
    return getattr(request, key, None)


def _looks_like_reasoning_artifact(value: str) -> bool:
    raw = str(value or "").strip().lower()
    if not raw:
        return False
    return is_reasoning_artifact_url(raw)
