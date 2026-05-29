from __future__ import annotations

"""Canonical SafetyGate authority.

All engines must pass through this module before execution.
`alisx.core.safety_gate` is kept as a deprecated compatibility import only.
"""

from dataclasses import asdict, dataclass, field
from typing import Any

from alisx.core.decision_contract import FinalStatus
from alisx.core.scope import ScopeDecision, ScopeGate, ScopePolicy
from alisx.registry.safety_rules import (
    ACTIVE_METHODS,
    SAFE_METHODS,
    SafetyClassification,
    classify_request,
    is_blocked_classification,
)
from alisx.core.runtime_matrix import active_values, evidence_values, explicit_authorized as matrix_explicit_authorized
from alisx.core.env_policy import lab_max_power_enabled
from alisx.core.policy_authority import runtime_decision_authority, PolicyAction


@dataclass(frozen=True)
class SafetyEnv:
    authorized_active_mode: bool = False
    full_local_evidence: bool = False
    allow_race_tests: bool = False
    allow_state_changing_tests: bool = False
    explicit_authorized_mode: bool = False

    @classmethod
    def from_env(cls) -> "SafetyEnv":
        src = active_values()
        return cls(
            authorized_active_mode=src.authorized_active_mode,
            full_local_evidence=evidence_values().full_local_evidence,
            allow_race_tests=src.allow_race_tests,
            allow_state_changing_tests=src.allow_state_changing_tests,
            explicit_authorized_mode=src.explicit_authorized_mode,
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class SafetyDecision:
    allowed: bool
    status: FinalStatus
    classification: SafetyClassification
    reason: str
    scope: ScopeDecision | None = None
    checks: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["status"] = self.status.value
        data["classification"] = self.classification.value
        if self.scope:
            data["scope"] = self.scope.to_dict()
        return data


class SafetyGate:
    def __init__(self, scope_policy: ScopePolicy | None = None, env: SafetyEnv | None = None) -> None:
        self.scope_gate = ScopeGate(scope_policy)
        self.env = env or SafetyEnv.from_env()

    def evaluate(self, request: Any, *, engine: str = "unknown", count_rate: bool = False) -> SafetyDecision:
        url = str(_request_value(request, "url") or _request_value(request, "target_url") or _request_value(request, "endpoint") or "")
        method = str(_request_value(request, "method") or "GET").upper()
        body = _request_value(request, "body") if _request_value(request, "body") is not None else _request_value(request, "json")
        path = str(_request_value(request, "path") or "")
        action_type = _request_value(request, "action_type") or _request_value(request, "action")
        profile = _request_value(request, "profile")
        scope = _request_value(request, "scope")
        scope_decision = self.scope_gate.check_request(request, count_rate=count_rate)
        classification = classify_request(method, url, body, path=path, action_type=str(action_type or ""), profile=profile, scope=scope)

        matrix_authorized = matrix_explicit_authorized(profile=profile, scope=scope, request=request)
        request_explicit_authorized = bool(_request_value(request, "explicit_authorized_mode") or _request_value(request, "explicit_authorized"))
        is_explicit_authorized = bool(matrix_authorized and (self.env.explicit_authorized_mode or request_explicit_authorized))

        checks = {
            "engine": engine,
            "method": method,
            "url": url,
            "env": self.env.to_dict(),
            "safe_method": method in SAFE_METHODS,
            "active_method": method in ACTIVE_METHODS,
            "classification": classification.value,
            "path": path,
            "action_type": str(action_type or ""),
            "profile": profile,
            "scope": scope,
            "runtime_matrix_explicit_authorized_mode": matrix_authorized,
            "env_explicit_authorized_mode": self.env.explicit_authorized_mode,
            "request_explicit_authorized_mode": request_explicit_authorized,
            "explicit_authorized_mode": is_explicit_authorized,
            "direct_execution_allowed": False,
            "required_flow": "engine -> SafetyGate -> UnifiedExecutor",
        }
        policy_decision = runtime_decision_authority().decide_execution(
            request,
            source=f"SafetyGate:{engine}",
            scope_allowed=scope_decision.allowed,
            scope_reason=scope_decision.reason,
            classification=classification.value,
            method=method,
            url=url,
        )
        checks["runtime_policy_decision"] = policy_decision.to_dict()
        if not scope_decision.allowed or policy_decision.action == PolicyAction.BLOCKED:
            return SafetyDecision(False, FinalStatus.BLOCKED_BY_SCOPE, classification, policy_decision.reason or scope_decision.reason, scope_decision, checks)
        if lab_max_power_enabled():
            if policy_decision.action == PolicyAction.NEEDS_MATERIALIZATION:
                return SafetyDecision(False, FinalStatus.INCONCLUSIVE, classification, policy_decision.reason, scope_decision, checks)
            checks["lab_max_power_bypass"] = True
            checks["single_policy_owner"] = policy_decision.authority
            return SafetyDecision(True, FinalStatus.INCONCLUSIVE, classification, policy_decision.reason, scope_decision, checks)
        if is_blocked_classification(classification) and not is_explicit_authorized:
            return SafetyDecision(False, FinalStatus.BLOCKED_BY_SAFETY, classification, "explicit_authorized_mode_required:" + classification.value.lower(), scope_decision, checks)
        if is_blocked_classification(classification) and not self.env.allow_state_changing_tests:
            return SafetyDecision(False, FinalStatus.BLOCKED_BY_SAFETY, classification, "state_changing_tests_disabled_for_high_risk_action", scope_decision, checks)
        if method in ACTIVE_METHODS and not self.env.authorized_active_mode:
            return SafetyDecision(False, FinalStatus.BLOCKED_BY_SAFETY, classification, "active_mode_required", scope_decision, checks)
        if method in ACTIVE_METHODS and not self.env.allow_state_changing_tests:
            return SafetyDecision(False, FinalStatus.BLOCKED_BY_SAFETY, classification, "state_changing_tests_disabled", scope_decision, checks)
        return SafetyDecision(True, FinalStatus.INCONCLUSIVE, classification, "allowed_by_scope_and_safety", scope_decision, checks)

    def require_allowed(self, request: Any, *, engine: str = "unknown") -> SafetyDecision:
        decision = self.evaluate(request, engine=engine, count_rate=True)
        if not decision.allowed:
            raise SafetyGateBlocked(decision)
        return decision


class SafetyGateBlocked(RuntimeError):
    def __init__(self, decision: SafetyDecision):
        super().__init__(f"{decision.status.value}: {decision.reason}")
        self.decision = decision


def _request_value(request: Any, key: str) -> Any:
    if isinstance(request, dict):
        return request.get(key)
    return getattr(request, key, None)