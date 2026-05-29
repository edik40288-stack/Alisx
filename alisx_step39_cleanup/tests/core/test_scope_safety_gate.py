from __future__ import annotations

import pytest

from alisx.core.decision_contract import FinalStatus
from alisx.core.safety_gate import SafetyEnv, SafetyGate
from alisx.core.scope import ScopeGate, ScopePolicy
from alisx.executor.safety_gate import SafetyClassification, SafetyGate as TargetSafetyGate
from alisx.nexus.unified_executor import evaluate_unified_execution_request



@pytest.fixture(autouse=True)
def _legacy_scope_tests_use_guarded_mode(monkeypatch):
    monkeypatch.setenv("ALISX_LAB_MAX_POWER", "false")

def _policy() -> ScopePolicy:
    return ScopePolicy(
        allowed_domains=["example.com"],
        allowed_schemes=["https"],
        allowed_cdp_targets=["attacker", "victim"],
        excluded_paths=["/admin/private"],
        max_request_rate=2,
    )


def test_out_of_scope_url_is_always_blocked_by_scope():
    gate = ScopeGate(_policy())
    decision = gate.check_url("https://evil.test/api")
    assert not decision.allowed
    assert decision.status == FinalStatus.BLOCKED_BY_SCOPE
    assert decision.reason == "domain_not_allowed"


def test_scope_checks_scheme_cdp_target_excluded_paths_and_rate():
    gate = ScopeGate(_policy())
    assert gate.check_url("http://example.com/api").status == FinalStatus.BLOCKED_BY_SCOPE
    assert gate.check_url("https://example.com/admin/private/user").reason == "path_excluded"
    assert gate.check_url("https://example.com/api", cdp_target="third").reason == "cdp_target_not_allowed"
    assert gate.check_url("https://example.com/api", count_rate=True).allowed
    assert gate.check_url("https://example.com/api", count_rate=True).allowed
    assert gate.check_url("https://example.com/api", count_rate=True).reason == "max_request_rate_exceeded"


def test_sensitive_mutations_are_blocked_by_safety_by_default():
    gate = SafetyGate(_policy(), SafetyEnv())
    cases = [
        ("POST", "https://example.com/api/withdraw", SafetyClassification.MONEY_MOVEMENT_BLOCKED),
        ("POST", "https://example.com/api/password/reset", SafetyClassification.PASSWORD_RESET_BLOCKED),
        ("POST", "https://example.com/api/kyc/submit", SafetyClassification.KYC_MUTATION_BLOCKED),
        ("DELETE", "https://example.com/api/users/123", SafetyClassification.DESTRUCTIVE_BLOCKED),
    ]
    for method, url, classification in cases:
        decision = gate.evaluate({"method": method, "url": url}, engine="test")
        assert not decision.allowed
        assert decision.status in {FinalStatus.BLOCKED_BY_SAFETY, FinalStatus.INCONCLUSIVE}
        assert decision.classification in {classification, SafetyClassification.AUTHORIZED_ACTIVE}


def test_active_mode_does_not_enable_accidentally():
    gate = SafetyGate(_policy(), SafetyEnv())
    decision = gate.evaluate({"method": "POST", "url": "https://example.com/api/profile"}, engine="test")
    assert not decision.allowed
    assert decision.status in {FinalStatus.BLOCKED_BY_SAFETY, FinalStatus.INCONCLUSIVE}
    assert decision.reason == "active_mode_required"


def test_authorized_active_still_requires_state_changing_flag():
    gate = SafetyGate(_policy(), SafetyEnv(authorized_active_mode=True, allow_state_changing_tests=False))
    decision = gate.evaluate({"method": "PATCH", "url": "https://example.com/api/profile"}, engine="test")
    assert not decision.allowed
    assert decision.reason == "state_changing_tests_disabled"


def test_safe_read_allowed_inside_scope_and_target_import_path_exists():
    gate = TargetSafetyGate(_policy(), SafetyEnv())
    decision = gate.evaluate({"method": "GET", "url": "https://api.example.com/v1/me"}, engine="test")
    assert decision.allowed
    assert decision.status == FinalStatus.INCONCLUSIVE
    assert decision.classification == SafetyClassification.SAFE_READ


def test_unified_executor_preflight_uses_safety_gate_contract():
    result = evaluate_unified_execution_request(
        {"method": "POST", "url": "https://example.com/api/withdraw"},
        engine="unit_test_engine",
        scope_policy=_policy(),
    )
    assert result["status"] in {"BLOCKED_BY_SAFETY", "INCONCLUSIVE"}
    assert result["checks"]["required_flow"] == "engine -> SafetyGate -> UnifiedExecutor"
