from alisx.core.safety_gate import SafetyEnv, SafetyGate
from alisx.core.scope import ScopePolicy
from alisx.decisions.decision_engine import DecisionEngine
from alisx.engines.misconfig.engine import MisconfigurationEngine, MisconfigProbeType
from alisx.executor.unified_executor import UnifiedExecutor


def _engine():
    scope = ScopePolicy(allowed_domains=["target.test"], allowed_schemes=["https"])
    gate = SafetyGate(scope, SafetyEnv())
    return MisconfigurationEngine(executor=UnifiedExecutor(gate), decision_engine=DecisionEngine())


def test_misconfig_plans_debug_paths_and_source_maps():
    engine = _engine()
    probes = engine.plan(requests=[{
        "id": "bundle",
        "method": "GET",
        "url": "https://target.test/static/app.js.map",
        "response_body": "const API_KEY='secret'; // hidden admin route /admin/internal",
    }])
    types = {p.probe_type for p in probes}
    assert MisconfigProbeType.SOURCE_MAP in types
    assert MisconfigProbeType.DEBUG_PATH in types
    assert all(p.candidate.metadata["direct_execution_allowed"] is False for p in probes)


def test_cors_requires_reflection_credentials_and_private_data_for_confirmable_signal():
    engine = _engine()
    result = engine.run(requests=[{
        "id": "cors",
        "method": "GET",
        "url": "https://target.test/api/account/me",
        "response_headers": {
            "Access-Control-Allow-Origin": "https://attacker.invalid",
            "Access-Control-Allow-Credentials": "true",
        },
        "response_body": '{"account_id":"acct_1","email":"victim@example.com"}',
    }])
    cors_attempts = [a for a in result.attempts if a.details["probe"]["probe_type"] == MisconfigProbeType.CORS_REFLECTION.value]
    assert cors_attempts
    obs = cors_attempts[0].details["observation"]
    assert obs["cors_reflected_attacker_origin"] is True
    assert obs["actual_unauthorized_access"] is True
    assert cors_attempts[0].details["engine_can_confirm"] is False
    assert result.metrics["final_authority"] == "DecisionEngine"


def test_missing_headers_are_hardening_not_confirmed():
    engine = _engine()
    result = engine.run(requests=[{
        "id": "headers",
        "method": "GET",
        "url": "https://target.test/",
        "response_headers": {"server": "nginx"},
        "response_body": "public page",
    }])
    header_attempts = [a for a in result.attempts if a.details["probe"]["probe_type"] == MisconfigProbeType.SECURITY_HEADERS.value]
    assert header_attempts
    assert header_attempts[0].details["observation"]["headers_only_hardening"] is True
    assert all(d.status.value != "CONFIRMED" for d in result.decisions)


def test_graphql_introspection_probe_uses_preflight_headers():
    engine = _engine()
    probes = engine.plan(requests=[{"method": "POST", "url": "https://target.test/graphql", "json": {"query": "query Me { me { id } }"}}])
    gql = [p for p in probes if p.probe_type == MisconfigProbeType.GRAPHQL_INTROSPECTION][0]
    attempt = engine.verify_probe(gql)
    assert attempt.details["execution"]["mode"] == "graphql-replay"
    assert attempt.details["engine_can_confirm"] is False

from alisx.core.decision_contract import FinalStatus
from alisx.core.evidence_store import EvidenceStore
from alisx.executor.unified_executor import ExecutionMode, ExecutionResult, ExecutorStatus


class FakeExecutedExecutor:
    def __init__(self, *, status_code=200, body='', repeatability=2):
        self.calls = []
        self.status_code = status_code
        self.body = body
        self.repeatability = repeatability

    def execute(self, candidate, *, engine="unknown", mode=ExecutionMode.AUTO):
        self.calls.append({"candidate": candidate, "engine": engine, "mode": mode})
        candidate_id = candidate.get("candidate_id") if isinstance(candidate, dict) else "fake"
        return ExecutionResult(
            candidate_id=candidate_id,
            status=ExecutorStatus.EXECUTED,
            mode=mode if isinstance(mode, ExecutionMode) else ExecutionMode(mode),
            executed_check=True,
            reason="fake_live_controlled_lab",
            output={
                "adapter_result": {
                    "success": True,
                    "status_code": self.status_code,
                    "body": self.body,
                    "body_sample": self.body,
                    "repeatability": self.repeatability,
                    "live_executed": True,
                },
                "repeatability": self.repeatability,
            },
        )


def test_cors_public_only_is_refuted_even_when_reflected_credentials(tmp_path):
    engine = MisconfigurationEngine(
        executor=FakeExecutedExecutor(body="public marketing page"),
        decision_engine=DecisionEngine(),
        evidence_store=EvidenceStore(tmp_path / "evidence"),
    )
    result = engine.run(requests=[{
        "id": "cors_public",
        "method": "GET",
        "url": "https://target.test/public/status",
        "response_headers": {
            "Access-Control-Allow-Origin": "https://attacker.invalid",
            "Access-Control-Allow-Credentials": "true",
        },
        "response_body": "public marketing page",
        "response_status": 200,
    }])
    cors_decision = [d for d in result.decisions if d.attempts[0].details["probe"]["probe_type"] == MisconfigProbeType.CORS_REFLECTION.value][0]
    assert cors_decision.status is FinalStatus.REFUTED
    assert cors_decision.reason in {"cors_public_only_not_private_data_exposure", "public_object_not_authorization_bypass", "same_public_response"}


def test_cors_private_with_credentials_can_confirm_only_with_evidence(tmp_path):
    engine = MisconfigurationEngine(
        executor=FakeExecutedExecutor(body='{"account_id":"acct_1","email":"victim@example.test"}'),
        decision_engine=DecisionEngine(),
        evidence_store=EvidenceStore(tmp_path / "evidence"),
    )
    result = engine.run(requests=[{
        "id": "cors_private",
        "method": "GET",
        "url": "https://target.test/api/account/me",
        "response_headers": {
            "Access-Control-Allow-Origin": "https://attacker.invalid",
            "Access-Control-Allow-Credentials": "true",
        },
        "response_body": '{"account_id":"acct_1","email":"victim@example.test"}',
        "response_status": 200,
    }])
    cors_decision = [d for d in result.decisions if d.attempts[0].details["probe"]["probe_type"] == MisconfigProbeType.CORS_REFLECTION.value][0]
    assert cors_decision.status is FinalStatus.CONFIRMED
    assert cors_decision.evidence_refs
    assert cors_decision.metadata["final_authority"] == "alisx.decisions.decision_engine.DecisionEngine"


def test_missing_csp_only_is_hardening_inconclusive(tmp_path):
    engine = MisconfigurationEngine(
        executor=FakeExecutedExecutor(body="public page"),
        decision_engine=DecisionEngine(),
        evidence_store=EvidenceStore(tmp_path / "evidence"),
    )
    result = engine.run(requests=[{
        "id": "headers2",
        "method": "GET",
        "url": "https://target.test/",
        "response_headers": {"server": "nginx"},
        "response_body": "public page",
        "response_status": 200,
    }])
    header_decision = [d for d in result.decisions if d.attempts[0].details["probe"]["probe_type"] == MisconfigProbeType.SECURITY_HEADERS.value][0]
    assert header_decision.status is FinalStatus.INCONCLUSIVE
    assert header_decision.metadata["classification"] == "HARDENING"


def test_source_map_with_secret_can_confirm_with_sensitive_evidence(tmp_path):
    engine = MisconfigurationEngine(
        executor=FakeExecutedExecutor(body="const API_KEY='secret'; const admin='/admin/internal';"),
        decision_engine=DecisionEngine(),
        evidence_store=EvidenceStore(tmp_path / "evidence"),
    )
    result = engine.run(requests=[{
        "id": "sourcemap_secret",
        "method": "GET",
        "url": "https://target.test/static/app.js.map",
        "response_body": "const API_KEY='secret'; const admin='/admin/internal';",
        "response_headers": {"content-type": "application/json"},
        "response_status": 200,
    }])
    source_decision = [d for d in result.decisions if d.attempts[0].details["probe"]["probe_type"] == MisconfigProbeType.SOURCE_MAP.value][0]
    assert source_decision.status is FinalStatus.CONFIRMED
    assert source_decision.evidence_refs
