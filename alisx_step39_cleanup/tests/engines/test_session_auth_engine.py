from alisx.core.safety_gate import SafetyEnv, SafetyGate
from alisx.engines.session_auth.engine import (
    SessionAuthEngine,
    SessionAuthProbeType,
    redact_sensitive,
)
from alisx.executor.unified_executor import UnifiedExecutor


def test_session_auth_plans_safe_session_probes_without_raw_tokens():
    engine = SessionAuthEngine()
    probes = engine.plan(requests=[{
        "id": "r1",
        "role": "attacker",
        "method": "GET",
        "url": "https://example.com/api/session/validate?userId=123&token=secret",
        "headers": {"Authorization": "Bearer abc.def", "Cookie": "sid=secret"},
        "response_body": '{"user_id":"123","session_id":"s1"}',
    }])
    types = {p.probe_type for p in probes}
    assert SessionAuthProbeType.NO_COOKIES in types
    assert SessionAuthProbeType.MISSING_TOKEN in types
    assert SessionAuthProbeType.SESSION_VALIDATE_CROSS_USER_ID in types
    serialized = str([p.to_dict() for p in probes])
    assert "abc.def" not in serialized
    assert "sid=secret" not in serialized
    assert "<redacted>" in serialized


def test_password_reset_probe_is_passive_and_blocked_from_mutation_by_default():
    engine = SessionAuthEngine()
    probes = engine.plan(requests=[{
        "id": "reset-own",
        "role": "attacker",
        "own_account": True,
        "method": "POST",
        "url": "https://example.com/api/password/reset",
        "json": {"email": "attacker@example.com"},
    }])
    assert len(probes) == 1
    assert probes[0].probe_type == SessionAuthProbeType.OWN_ACCOUNT_PASSWORD_RESET_PASSIVE
    assert probes[0].passive_only is True
    attempt = engine.verify_probe(probes[0])
    assert attempt.details["engine_can_confirm"] is False
    assert attempt.details["probe"]["request"]["json"]["email"] == "attacker@example.com"


def test_third_party_password_reset_is_not_planned():
    engine = SessionAuthEngine()
    probes = engine.plan(requests=[{
        "id": "reset-third-party",
        "role": "unknown",
        "method": "POST",
        "url": "https://example.com/api/password/reset",
        "json": {"email": "victim@example.com"},
    }])
    assert probes == []


def test_raw_tokens_redacted_recursively():
    payload = {
        "headers": {"Authorization": "Bearer supersecret", "Cookie": "sid=raw"},
        "url": "https://example.com/oauth/callback?code=abc&state=xyz",
        "body": "access_token=rawtoken&safe=value",
    }
    redacted = redact_sensitive(payload)
    text = str(redacted)
    assert "supersecret" not in text
    assert "sid=raw" not in text
    assert "code=abc" not in text
    assert "state=xyz" not in text
    assert "access_token=rawtoken" not in text


def test_run_routes_through_unified_executor_and_decision_engine_only():
    gate = SafetyGate(env=SafetyEnv())
    engine = SessionAuthEngine(executor=UnifiedExecutor(gate))
    result = engine.run(requests=[{
        "id": "me",
        "role": "attacker",
        "method": "GET",
        "url": "https://example.com/api/session/me",
        "headers": {"Authorization": "Bearer abc"},
        "response_body": '{"user_id":"attacker"}',
    }])
    assert result.metrics["final_authority"] == "DecisionEngine"
    assert result.metrics["direct_execution_allowed"] is False
    assert result.attempts
    assert all(a.details["engine_can_confirm"] is False for a in result.attempts)

from pathlib import Path
from alisx.core.decision_contract import FinalStatus
from alisx.core.evidence_store import EvidenceStore
from alisx.executor.unified_executor import ExecutionMode, ExecutionResult, ExecutorStatus


class _SessionExecutor:
    def __init__(self, status_code=200, body='{"user_id":"victim","session_id":"s1","email":"v@example.com"}'):
        self.status_code = status_code
        self.body = body
        self.seen = []

    def execute(self, candidate, *, engine="unknown", mode=ExecutionMode.AUTO):
        self.seen.append(candidate)
        return ExecutionResult(
            candidate_id=str(candidate.get("candidate_id", "sess")),
            status=ExecutorStatus.EXECUTED,
            mode=mode if isinstance(mode, ExecutionMode) else ExecutionMode(mode),
            executed_check=True,
            reason="lab_executed",
            output={
                "adapter_result": {
                    "success": True,
                    "live_executed": True,
                    "status_code": self.status_code,
                    "body": self.body,
                    "headers": {"Content-Type": "application/json"},
                },
                "live_executed": True,
            },
        )


def test_protected_endpoint_works_after_logout_confirmed(tmp_path):
    executor = _SessionExecutor(status_code=200)
    engine = SessionAuthEngine(executor=executor, evidence_store=EvidenceStore(tmp_path / "evidence"))
    probes = engine.plan(requests=[{
        "id": "logout-stale",
        "role": "attacker",
        "own_account": True,
        "method": "GET",
        "url": "https://example.com/api/session/logout/validate",
        "headers": {"Authorization": "Bearer should_not_report", "Cookie": "sid=secret"},
    }])
    stale = [p for p in probes if p.probe_type == SessionAuthProbeType.OWN_ACCOUNT_STALE_AFTER_LOGOUT][0]
    result = engine.run(requests=[stale.request], identity_profiles=[{"role": "attacker", "controlled": True}], state_capability_graph={})
    assert any(d.status == FinalStatus.CONFIRMED for d in result.decisions)
    serialized = str(result.to_dict())
    assert "should_not_report" not in serialized
    assert "sid=secret" not in serialized


def test_token_invalidated_refuted(tmp_path):
    executor = _SessionExecutor(status_code=401, body='{"error":"unauthorized"}')
    engine = SessionAuthEngine(executor=executor, evidence_store=EvidenceStore(tmp_path / "evidence"))
    result = engine.run(requests=[{
        "id": "logout-stale",
        "role": "attacker",
        "own_account": True,
        "method": "GET",
        "url": "https://example.com/api/session/logout/validate",
        "headers": {"Authorization": "Bearer deadtoken"},
    }], identity_profiles=[{"role": "attacker", "controlled": True}])
    assert any(d.status == FinalStatus.REFUTED for d in result.decisions)


def test_uncontrolled_account_is_not_probed_when_profiles_are_declared():
    engine = SessionAuthEngine()
    probes = engine.plan(
        requests=[{
            "id": "third-party-refresh",
            "role": "victim",
            "controlled_account": False,
            "method": "GET",
            "url": "https://example.com/api/session/refresh-token/validate",
            "headers": {"Authorization": "Bearer victim_secret"},
        }],
        identity_profiles=[{"role": "attacker", "controlled": True}],
    )
    assert probes == []
