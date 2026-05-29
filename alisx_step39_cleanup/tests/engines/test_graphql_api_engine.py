from __future__ import annotations

from alisx.core.decision_contract import FinalStatus
from alisx.core.evidence_store import EvidenceStore
from alisx.engines.graphql_api.engine import GraphQLAPIEngine, GraphQLAPIProbeType
from alisx.executor.unified_executor import ExecutionMode, ExecutionResult, ExecutorStatus


class FakeExecutor:
    def __init__(self, *, body='{"walletId":"wallet_victim","email":"v@example.test"}', status_code=200, replay_pass=True):
        self.calls = []
        self.body = body
        self.status_code = status_code
        self.replay_pass = replay_pass

    def execute(self, candidate, *, engine="unknown", mode=ExecutionMode.AUTO):
        self.calls.append({"candidate": candidate, "engine": engine, "mode": mode})
        candidate_id = candidate.get("candidate_id") if isinstance(candidate, dict) else "fake"
        request = candidate.get("request", {}) if isinstance(candidate, dict) else {}
        request["response_body"] = self.body
        request["status"] = self.status_code
        return ExecutionResult(
            candidate_id=candidate_id,
            status=ExecutorStatus.EXECUTED,
            mode=mode if isinstance(mode, ExecutionMode) else ExecutionMode(mode),
            executed_check=True,
            reason="fake",
            output={"adapter_result": {"success": True, "status_code": self.status_code, "body": self.body, "repeatability": 2 if self.replay_pass else 1}},
        )


class BlockedExecutor:
    def execute(self, candidate, *, engine="unknown", mode=ExecutionMode.AUTO):
        candidate_id = candidate.get("candidate_id") if isinstance(candidate, dict) else "blocked"
        return ExecutionResult(
            candidate_id=candidate_id,
            status=ExecutorStatus.BLOCKED_BY_SAFETY,
            mode=ExecutionMode.GRAPHQL_REPLAY,
            executed_check=False,
            reason="blocked",
        )


def _graphql_ops():
    return [
        {
            "operation_id": "op_attacker_wallet",
            "role": "attacker",
            "endpoint": "https://target.test/graphql",
            "operationName": "GetWallet",
            "kind": "query",
            "query": "query GetWallet($walletId: ID!) { wallet(id: $walletId) { walletId balance email } }",
            "variables": {"walletId": "wallet_attacker"},
            "headers_required": {},
            "safe_to_replay": True,
            "state_changing": False,
            "source_artifact": "attacker_gql",
        },
        {
            "operation_id": "op_victim_wallet",
            "role": "victim",
            "endpoint": "https://target.test/graphql",
            "operationName": "GetWallet",
            "kind": "query",
            "query": "query GetWallet($walletId: ID!) { wallet(id: $walletId) { walletId balance email } }",
            "variables": {"walletId": "wallet_victim"},
            "headers_required": {},
            "safe_to_replay": True,
            "state_changing": False,
            "source_artifact": "victim_gql",
        },
    ]


def _entities():
    return [
        {"value": "wallet_attacker", "type": "wallet_id", "owner_role": "attacker", "safe_to_force": True, "sensitive_class": "financial_object"},
        {"value": "wallet_victim", "type": "wallet_id", "owner_role": "victim", "safe_to_force": True, "sensitive_class": "financial_object"},
        {"value": "victim@example.test", "type": "email", "owner_role": "victim", "safe_to_force": False},
    ]


def test_graphql_variable_bola_builds_executable_envelope_and_uses_apollo_preflight_headers(tmp_path):
    engine = GraphQLAPIEngine(executor=FakeExecutor(), evidence_store=EvidenceStore(tmp_path / "evidence"))
    probes = engine.plan(graphql_operations=_graphql_ops(), entity_warehouse=_entities())
    bola = [p for p in probes if p.probe_type is GraphQLAPIProbeType.GRAPHQL_BOLA_VARIABLE]
    assert bola
    probe = bola[0]
    assert probe.request["json"]["variables"]["walletId"] == "wallet_victim"
    assert probe.request["headers"]["content-type"] == "application/json"
    assert probe.request["headers"]["apollo-require-preflight"] == "true"
    assert probe.request["headers"]["x-apollo-operation-name"] == "GetWallet"
    assert probe.variable_path == "variables.walletId"


def test_graphql_bola_decision_can_confirm_only_through_decision_engine(tmp_path):
    engine = GraphQLAPIEngine(executor=FakeExecutor(), evidence_store=EvidenceStore(tmp_path / "evidence"))
    result = engine.run(graphql_operations=_graphql_ops(), entity_warehouse=_entities())
    assert result.attempts
    assert result.attempts[0].details["engine_can_confirm"] is False
    assert result.decisions[0].status is FinalStatus.CONFIRMED
    assert result.decisions[0].metadata["final_authority"] == "alisx.decisions.decision_engine.DecisionEngine"


def test_graphql_refuted_on_403_or_empty_response(tmp_path):
    engine = GraphQLAPIEngine(executor=FakeExecutor(status_code=403, body="Forbidden"), evidence_store=EvidenceStore(tmp_path / "evidence"))
    result = engine.run(graphql_operations=_graphql_ops(), entity_warehouse=_entities())
    assert result.decisions[0].status is FinalStatus.REFUTED


def test_email_entities_are_not_used_for_graphql_variable_forcing():
    ops = [
        {
            "operation_id": "op_email",
            "role": "attacker",
            "endpoint": "https://target.test/graphql",
            "operationName": "GetUser",
            "kind": "query",
            "query": "query GetUser($email: String!) { user(email: $email) { email } }",
            "variables": {"email": "attacker@example.test"},
            "safe_to_replay": True,
            "state_changing": False,
        }
    ]
    entities = [
        {"value": "attacker@example.test", "type": "email", "owner_role": "attacker", "safe_to_force": False},
        {"value": "victim@example.test", "type": "email", "owner_role": "victim", "safe_to_force": False},
    ]
    probes = GraphQLAPIEngine().plan(graphql_operations=ops, entity_warehouse=entities)
    assert [p for p in probes if p.probe_type is GraphQLAPIProbeType.GRAPHQL_BOLA_VARIABLE] == []


def test_introspection_and_fragment_queries_are_planned_but_remain_decision_engine_controlled(tmp_path):
    ops = [
        {
            "operation_id": "op_schema",
            "role": "attacker",
            "endpoint": "https://target.test/graphql",
            "operationName": "IntrospectionQuery",
            "kind": "query",
            "query": "query IntrospectionQuery { __schema { types { name fields { name } } } }",
            "variables": {},
            "safe_to_replay": True,
            "state_changing": False,
        },
        {
            "operation_id": "op_frag",
            "role": "attacker",
            "endpoint": "https://target.test/graphql",
            "operationName": "GetProfile",
            "kind": "query",
            "query": "query GetProfile { profile { ...PrivateFields } } fragment PrivateFields on User { email }",
            "variables": {},
            "safe_to_replay": True,
            "state_changing": False,
        },
    ]
    engine = GraphQLAPIEngine(executor=FakeExecutor(body='{"__schema":{"types":[{"name":"User","fields":[{"name":"email"}]}]}}'), evidence_store=EvidenceStore(tmp_path / "evidence"))
    result = engine.run(graphql_operations=ops)
    probe_types = {probe.probe_type for probe in result.probes}
    assert GraphQLAPIProbeType.INTROSPECTION_EXPOSURE in probe_types
    assert GraphQLAPIProbeType.FRAGMENT_TRAVERSAL in probe_types
    assert all(attempt.details["engine_can_confirm"] is False for attempt in result.attempts)


def test_rest_parameter_tampering_variants_are_safe_read_only():
    requests = [
        {"id": "r1", "role": "attacker", "method": "GET", "url": "https://target.test/api/wallet/wallet_attacker?id=wallet_attacker"}
    ]
    probes = GraphQLAPIEngine().plan(requests=requests, entity_warehouse=_entities())
    rest = [p for p in probes if p.probe_type is GraphQLAPIProbeType.REST_PARAMETER_TAMPERING]
    assert rest
    assert any("wallet_victim" in p.request["url"] for p in rest)
    assert all(p.safety_classification == "SAFE_READ" for p in rest)


def test_blocked_executor_never_becomes_confirmed():
    result = GraphQLAPIEngine(executor=BlockedExecutor()).run(graphql_operations=_graphql_ops(), entity_warehouse=_entities())
    assert result.decisions[0].status is FinalStatus.BLOCKED_BY_SAFETY


def test_missing_graphql_payload_is_inconclusive_and_not_executed():
    fake = FakeExecutor()
    engine = GraphQLAPIEngine(executor=fake)
    result = engine.run(graphql_operations=[{
        "operation_id": "op_missing_payload",
        "role": "attacker",
        "endpoint": "https://target.test/graphql",
        "operationName": "GetWallet",
        "kind": "query",
        "query": "",
        "variables": {},
        "safe_to_replay": True,
        "state_changing": False,
    }])
    assert result.probes[0].probe_type is GraphQLAPIProbeType.MISSING_GRAPHQL_PAYLOAD
    assert result.attempts[0].executed_check is False
    assert result.attempts[0].details["pre_execution_guard"] == "missing_graphql_payload"
    assert result.decisions[0].status is FinalStatus.INCONCLUSIVE
    assert fake.calls == []


def test_graphql_mutation_blocked_by_default_before_executor():
    fake = FakeExecutor()
    engine = GraphQLAPIEngine(executor=fake)
    result = engine.run(graphql_operations=[{
        "operation_id": "op_update_wallet",
        "role": "attacker",
        "endpoint": "https://target.test/graphql",
        "operationName": "UpdateWallet",
        "kind": "mutation",
        "query": "mutation UpdateWallet($walletId: ID!) { updateWallet(id: $walletId) { walletId } }",
        "variables": {"walletId": "wallet_attacker"},
        "safe_to_replay": False,
        "state_changing": True,
    }])
    assert result.probes[0].probe_type is GraphQLAPIProbeType.MUTATION_BLOCKED
    assert result.attempts[0].status is FinalStatus.BLOCKED_BY_SAFETY
    assert result.decisions[0].status is FinalStatus.BLOCKED_BY_SAFETY
    assert fake.calls == []
