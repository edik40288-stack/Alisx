from alisx.core.safety_gate import SafetyEnv, SafetyGate
from alisx.core.scope import ScopePolicy
from alisx.decisions.decision_engine import DecisionEngine
from alisx.engines.race.engine import RaceEngine, RaceProbeType
from alisx.executor.unified_executor import ExecutorStatus, UnifiedExecutor


def _engine(*, allow_race_tests=False):
    scope = ScopePolicy(allowed_domains=["target.test"], allowed_schemes=["https"])
    gate = SafetyGate(scope, SafetyEnv(allow_race_tests=allow_race_tests))
    return RaceEngine(executor=UnifiedExecutor(gate), decision_engine=DecisionEngine())


def test_safe_metadata_race_is_planned_and_routed_through_executor():
    engine = _engine()
    result = engine.run(
        requests=[{"method": "GET", "url": "https://target.test/api/session/refresh-status", "status": 200}],
        surface_map=[{"method": "GET", "url": "https://target.test/api/session/refresh-status", "path": "/api/session/refresh-status"}],
    )
    assert result.probes
    assert any(p.probe_type == RaceProbeType.SESSION_TOKEN_REFRESH for p in result.probes)
    assert result.attempts
    assert all(a.details["engine_can_confirm"] is False for a in result.attempts)
    assert all(d.status.value != "CONFIRMED" for d in result.decisions)


def test_financial_race_is_blocked_by_default():
    engine = _engine()
    probe = engine.plan(
        requests=[{"method": "POST", "url": "https://target.test/api/wallet/withdraw", "json": {"amount": 100}}]
    )[0]
    assert probe.blocked_boundary is True
    attempt = engine.verify_probe(probe)
    assert attempt.executed_check is False
    assert attempt.details["execution"]["status"] == ExecutorStatus.BLOCKED_BY_SAFETY.value
    assert attempt.status.value == "BLOCKED_BY_SAFETY"


def test_kyc_and_destructive_races_are_forbidden_by_default():
    engine = _engine()
    probes = engine.plan(requests=[
        {"method": "POST", "url": "https://target.test/api/kyc/submit", "json": {"document": "x"}},
        {"method": "DELETE", "url": "https://target.test/api/rewards/claim/delete"},
    ])
    assert len(probes) == 2
    assert all(p.blocked_boundary for p in probes)
    attempts = [engine.verify_probe(p) for p in probes]
    assert all(a.status.value == "BLOCKED_BY_SAFETY" for a in attempts)


def test_rate_limit_race_can_execute_only_when_explicitly_enabled():
    disabled = _engine(allow_race_tests=False)
    enabled = _engine(allow_race_tests=True)
    req = {"method": "GET", "url": "https://target.test/api/rate-limit/status"}
    p_disabled = disabled.plan(requests=[req])[0]
    a_disabled = disabled.verify_probe(p_disabled)
    # safe metadata races are allowed by default, but live/risky race mode remains disabled.
    assert a_disabled.details["race_tests_enabled"] is False
    assert a_disabled.details["execution"]["output"]["adapter_result"]["executed_live"] is False

    p_enabled = enabled.plan(requests=[req])[0]
    a_enabled = enabled.verify_probe(p_enabled)
    assert a_enabled.details["race_tests_enabled"] is True
    assert a_enabled.status.value in {"INCONCLUSIVE", "ERROR"}


def test_race_engine_uses_decision_engine_as_final_authority():
    engine = _engine()
    result = engine.run(requests=[{"method": "GET", "url": "https://target.test/api/coupon/claim/status"}])
    assert result.metrics["final_authority"] == "DecisionEngine"
    assert result.metrics["direct_execution_allowed"] is False
    assert all(d.status.value != "CONFIRMED" for d in result.decisions)


class _ControlledRaceExecutor(UnifiedExecutor):
    def __init__(self, output, *, allow_race_tests=True):
        super().__init__(_engine(allow_race_tests=allow_race_tests).executor.safety_gate)
        self._output = output

    def execute(self, candidate, *, engine="unknown", mode=None):
        from alisx.executor.unified_executor import ExecutionMode, ExecutionResult
        return ExecutionResult(
            candidate_id="controlled_race",
            status=ExecutorStatus.EXECUTED,
            mode=ExecutionMode.RACE_BATCH,
            executed_check=True,
            reason="controlled_lab_race_result",
            output=self._output,
        )


def test_two_successes_where_one_expected_confirms_only_through_decision_engine():
    executor = _ControlledRaceExecutor({
        "multiple_successes_where_one_expected": True,
        "success_count": 2,
        "private_marker_observed": True,
        "evidence_refs": [{"ref_id": "ev_race_double_claim", "kind": "race_execution"}],
        "adapter_result": {"success": True, "planned_batches": 2, "live_executed": True},
        "live_executed": True,
    })
    engine = RaceEngine(executor=executor, decision_engine=DecisionEngine())
    result = engine.run(requests=[{"method": "GET", "url": "https://target.test/api/rewards/claim/status"}])
    assert result.decisions[0].status.value == "CONFIRMED"
    assert result.decisions[0].final_authority == "alisx.decisions.decision_engine.DecisionEngine"
    assert result.attempts[0].details["engine_can_confirm"] is False


def test_one_success_rest_denied_refuted():
    executor = _ControlledRaceExecutor({
        "multiple_successes_where_one_expected": False,
        "success_count": 1,
        "evidence_refs": [{"ref_id": "ev_race_single_success", "kind": "race_execution"}],
        "adapter_result": {"success": True, "planned_batches": 2, "live_executed": True},
        "live_executed": True,
    })
    engine = RaceEngine(executor=executor, decision_engine=DecisionEngine())
    result = engine.run(requests=[{"method": "GET", "url": "https://target.test/api/rewards/claim/status"}])
    assert result.decisions[0].status.value in {"REFUTED", "INCONCLUSIVE"}
    assert result.decisions[0].status.value != "CONFIRMED"


def test_race_engine_is_disabled_by_default_for_live_races():
    engine = _engine(allow_race_tests=False)
    result = engine.run(requests=[{"method": "GET", "url": "https://target.test/api/rewards/claim/status"}])
    assert result.metrics["safe_by_default"] is True
    assert result.attempts[0].details["race_tests_enabled"] is False
    assert result.attempts[0].details["execution"]["executed_check"] is False
    assert result.attempts[0].details["execution"]["status"] in {"DRY_RUN", "BLOCKED_BY_SAFETY"}
