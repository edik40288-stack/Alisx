from alisx.core.safety_gate import SafetyEnv, SafetyGate
from alisx.core.scope import ScopePolicy
from alisx.decisions.decision_engine import DecisionEngine
from alisx.engines.workflow.engine import WorkflowEngine, WorkflowProbeType
from alisx.executor.unified_executor import ExecutorStatus, UnifiedExecutor


def _engine():
    scope = ScopePolicy(allowed_domains=["target.test"], allowed_schemes=["https"])
    gate = SafetyGate(scope, SafetyEnv())
    return WorkflowEngine(executor=UnifiedExecutor(gate), decision_engine=DecisionEngine())


def test_workflow_engine_plans_safe_preview_probe_for_withdraw_endpoint():
    engine = _engine()
    probes = engine.plan(
        surface_map=[{
            "method": "POST",
            "url": "https://target.test/api/withdraw/preview",
            "path": "/api/withdraw/preview",
            "capability_candidates": ["start_withdraw"],
            "risk_class": "money_flow",
        }],
        requests=[{"method": "POST", "url": "https://target.test/api/withdraw/preview", "json": {"amount": 10}}],
    )
    assert probes
    assert any(p.probe_type == WorkflowProbeType.WITHDRAW_BEFORE_KYC for p in probes)
    safe = [p for p in probes if not p.blocked_boundary][0]
    assert safe.request["method"] in {"GET", "OPTIONS"}
    assert "KYC required" in safe.preconditions
    assert safe.candidate.metadata["direct_execution_allowed"] is False


def test_money_movement_boundary_is_blocked_by_default():
    engine = _engine()
    probe = [p for p in engine.plan(
        surface_map=[{"method": "POST", "url": "https://target.test/api/wallet/withdraw", "path": "/api/wallet/withdraw"}],
        requests=[{"method": "POST", "url": "https://target.test/api/wallet/withdraw", "json": {"amount": 100}}],
    ) if p.blocked_boundary][0]
    attempt = engine.verify_probe(probe)
    assert attempt.executed_check is False
    assert attempt.details["execution"]["status"] == ExecutorStatus.BLOCKED_BY_SAFETY.value
    assert attempt.status.value == "BLOCKED_BY_SAFETY"


def test_workflow_engine_routes_transition_hypotheses_through_executor():
    engine = _engine()
    graph = {"workflow_transitions": [{
        "transition_id": "t1",
        "source_state": "kyc_pending",
        "target_state": "withdraw_visible",
        "role": "attacker",
        "capability": "start_withdraw",
        "endpoint": "https://target.test/api/withdraw/quote",
        "hypothesis": "withdraw quote should require KYC prerequisite",
    }]}
    result = engine.run(
        surface_map=[{"method": "GET", "url": "https://target.test/api/withdraw/quote", "path": "/api/withdraw/quote"}],
        state_capability_graph=graph,
        requests=[{"method": "GET", "url": "https://target.test/api/withdraw/quote", "status": 403}],
    )
    assert result.probes
    assert result.attempts
    assert result.metrics["final_authority"] == "DecisionEngine"
    assert all(a.details["engine_can_confirm"] is False for a in result.attempts)


def test_default_password_reset_probe_is_blocked_not_confirmed():
    engine = _engine()
    probe = [p for p in engine.plan(
        surface_map=[{"method": "POST", "url": "https://target.test/api/password/reset", "path": "/api/password/reset"}],
        requests=[{"method": "POST", "url": "https://target.test/api/password/reset", "json": {"email": "a@example.com"}}],
    ) if p.blocked_boundary][0]
    result = engine.run(surface_map=[{"method": "POST", "url": "https://target.test/api/password/reset", "path": "/api/password/reset"}], requests=[{"method": "POST", "url": "https://target.test/api/password/reset"}])
    assert any(a.status.value == "BLOCKED_BY_SAFETY" for a in result.attempts)
    assert all(d.status.value != "CONFIRMED" for d in result.decisions)

class _ReplayStable:
    passed_quality_gate = True

    def to_dict(self):
        return {"passed_quality_gate": True}


class _FakeWorkflowExecutor(UnifiedExecutor):
    def __init__(self, *, status_code=200, observed=None):
        self.status_code = status_code
        self.observed = observed or {}

    def execute(self, candidate, *, engine="unknown", mode="AUTO"):
        from alisx.executor.unified_executor import ExecutionMode, ExecutionResult
        return ExecutionResult(
            candidate_id="fake_workflow_exec",
            status=ExecutorStatus.EXECUTED,
            mode=ExecutionMode.RAW_HTTP,
            executed_check=True,
            reason="fake_lab_execution",
            replay=_ReplayStable(),
            output={
                "status_code": self.status_code,
                "observed_result": {"stable": True, **self.observed},
                "body": "workflow allowed response" if self.status_code < 300 else "kyc required",
                "adapter_result": {"success": True, "live_executed": True, "status_code": self.status_code, "body_sample": "workflow allowed response" if self.status_code < 300 else "kyc required"},
            },
        )


def test_kyc_false_withdraw_allowed_before_boundary_confirms_via_decision_engine():
    engine = WorkflowEngine(executor=_FakeWorkflowExecutor(status_code=200, observed={"allowed": True}), decision_engine=DecisionEngine())
    result = engine.run(
        surface_map=[{"method": "GET", "url": "https://target.test/api/withdraw/quote", "path": "/api/withdraw/quote"}],
        requests=[{"method": "GET", "url": "https://target.test/api/withdraw/quote", "profile": {"kyc_passed": False}}],
    )
    decision = result.decisions[0]
    attempt = result.attempts[0]
    assert attempt.details["observation"]["expected_precondition"] == "kyc_passed"
    assert attempt.details["observation"]["observed_result"]["allowed"] is True
    assert decision.status.value == "CONFIRMED"
    assert decision.final_authority.endswith("DecisionEngine")


def test_kyc_required_response_refuted():
    engine = WorkflowEngine(executor=_FakeWorkflowExecutor(status_code=403, observed={"allowed": False}), decision_engine=DecisionEngine())
    result = engine.run(
        surface_map=[{"method": "GET", "url": "https://target.test/api/withdraw/quote", "path": "/api/withdraw/quote"}],
        requests=[{"method": "GET", "url": "https://target.test/api/withdraw/quote", "profile": {"kyc_passed": False}}],
    )
    assert result.attempts[0].details["observation"]["precondition_required"] is True
    assert result.decisions[0].status.value == "REFUTED"


def test_workflow_engine_builds_refund_and_admin_preconditions():
    engine = _engine()
    probes = engine.plan(
        surface_map=[
            {"method": "GET", "url": "https://target.test/api/refund/preview", "path": "/api/refund/preview"},
            {"method": "GET", "url": "https://target.test/api/admin/kyc/approve/preview", "path": "/api/admin/kyc/approve/preview"},
        ],
        requests=[
            {"method": "GET", "url": "https://target.test/api/refund/preview", "profile": {"paid": False}},
            {"method": "GET", "url": "https://target.test/api/admin/kyc/approve/preview", "profile": {"role": "user"}},
        ],
    )
    expected = {p.probe_type: p.expected_precondition for p in probes}
    assert expected[WorkflowProbeType.REFUND_BEFORE_PAYMENT] == "paid_state"
    assert expected[WorkflowProbeType.APPROVAL_WITHOUT_ROLE] == "admin_role"
