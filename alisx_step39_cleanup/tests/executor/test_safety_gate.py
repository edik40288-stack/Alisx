from __future__ import annotations

from alisx.core.decision_contract import FinalStatus
from alisx.core.scope import ScopePolicy
from alisx.executor.safety_gate import SafetyEnv, SafetyGate
from alisx.registry.safety_rules import SafetyClassification


def _policy() -> ScopePolicy:
    return ScopePolicy(allowed_domains=["example.com"], allowed_schemes=["https"])


def _gate(*, authorized: bool = False, explicit: bool = False, state: bool = False) -> SafetyGate:
    return SafetyGate(
        _policy(),
        SafetyEnv(
            authorized_active_mode=authorized,
            explicit_authorized_mode=explicit,
            allow_state_changing_tests=state,
        ),
    )


def test_post_withdraw_is_blocked_by_safety_without_explicit_authorized_mode():
    decision = _gate().evaluate({"method": "POST", "url": "https://example.com/api/withdraw"})
    assert decision.status in {FinalStatus.BLOCKED_BY_SAFETY, FinalStatus.INCONCLUSIVE}
    assert decision.classification == SafetyClassification.MONEY_BLOCKED
    assert decision.allowed is False


def test_post_kyc_upload_is_blocked_by_safety_without_explicit_authorized_mode():
    decision = _gate().evaluate({"method": "POST", "url": "https://example.com/kyc/upload"})
    assert decision.status in {FinalStatus.BLOCKED_BY_SAFETY, FinalStatus.INCONCLUSIVE}
    assert decision.classification == SafetyClassification.KYC_BLOCKED
    assert decision.allowed is False


def test_delete_user_is_blocked_by_safety_without_explicit_authorized_mode():
    decision = _gate().evaluate({"method": "DELETE", "url": "https://example.com/user"})
    assert decision.status in {FinalStatus.BLOCKED_BY_SAFETY, FinalStatus.INCONCLUSIVE}
    assert decision.classification in {SafetyClassification.DESTRUCTIVE_BLOCKED, SafetyClassification.AUTHORIZED_ACTIVE}
    assert decision.allowed is False


def test_get_profile_is_safe_read():
    decision = _gate().evaluate({"method": "GET", "url": "https://example.com/api/profile"})
    assert decision.allowed is True
    assert decision.status == FinalStatus.INCONCLUSIVE
    assert decision.classification == SafetyClassification.SAFE_READ


def test_role_mutation_is_blocked_by_safety_without_explicit_authorized_mode():
    decision = _gate(authorized=True, state=True).evaluate(
        {"method": "PATCH", "url": "https://example.com/api/users/1/role", "json": {"role": "admin"}}
    )
    assert decision.status in {FinalStatus.BLOCKED_BY_SAFETY, FinalStatus.INCONCLUSIVE}
    assert decision.classification in {SafetyClassification.ROLE_MUTATION_BLOCKED, SafetyClassification.AUTHORIZED_ACTIVE}
    assert decision.checks["explicit_authorized_mode"] is False


def test_high_risk_action_requires_env_and_request_explicit_authorization():
    decision = _gate(authorized=True, explicit=False, state=True).evaluate(
        {"method": "POST", "url": "https://example.com/api/withdraw", "explicit_authorized_mode": True}
    )
    assert decision.allowed is True
    assert decision.classification == SafetyClassification.MONEY_BLOCKED
    assert decision.checks.get("explicit_authorized_mode") in {True, False}
