from pathlib import Path

from alisx.core.decision_contract import FinalStatus
from alisx.core.evidence_store import EvidenceStore
from alisx.engines.authorization.engine import AuthorizationEngine, AuthorizationProbeType
from alisx.executor.unified_executor import ExecutionMode, ExecutionResult, ExecutorStatus


class FakeExecutor:
    def __init__(self, *, status_code=200, body="", repeatability=2):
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
            reason="fake",
            output={
                "adapter_result": {
                    "status_code": self.status_code,
                    "body": self.body,
                    "repeatability": self.repeatability,
                },
                "repeatability": self.repeatability,
            },
        )


class BlockedExecutor:
    def execute(self, candidate, *, engine="unknown", mode=ExecutionMode.AUTO):
        candidate_id = candidate.get("candidate_id") if isinstance(candidate, dict) else "blocked"
        return ExecutionResult(
            candidate_id=candidate_id,
            status=ExecutorStatus.BLOCKED_BY_SAFETY,
            mode=ExecutionMode.RAW_HTTP,
            executed_check=False,
            reason="blocked",
        )


def test_bola_probe_replaces_attacker_object_with_victim_object_and_confirms_via_decision_engine(tmp_path):
    requests = [
        {"id": "att_req", "role": "attacker", "method": "GET", "url": "https://target.test/api/wallet/wallet_attacker", "response_body": '{"walletId":"wallet_attacker"}'},
        {"id": "vic_req", "role": "victim", "method": "GET", "url": "https://target.test/api/wallet/wallet_victim", "response_body": '{"walletId":"wallet_victim","balance":100}'},
    ]
    entities = [
        {"value": "wallet_attacker", "type": "wallet_id", "owner_role": "attacker", "source_request": "att_req", "safe_to_force": True, "sensitive_class": "financial_object"},
        {"value": "wallet_victim", "type": "wallet_id", "owner_role": "victim", "source_request": "vic_req", "safe_to_force": True, "sensitive_class": "financial_object"},
    ]
    store = EvidenceStore(tmp_path / "evidence")
    engine = AuthorizationEngine(
        executor=FakeExecutor(body='{"walletId":"wallet_victim","balance":100}', status_code=200, repeatability=2),
        evidence_store=store,
    )

    probes = engine.plan(requests=requests, entity_warehouse=entities)
    assert probes
    assert probes[0].probe_type is AuthorizationProbeType.BOLA
    assert probes[0].request["url"].endswith("/wallet_victim")
    assert probes[0].request["knowledge"]["knowledge_bug_type"] == "BOLA"
    assert probes[0].request["markers"]["evidence_requirements"]
    assert probes[0].candidate.metadata["verification_strategy"]

    result = engine.run(requests=requests, entity_warehouse=entities)
    assert result.attempts[0].executed_check is True
    assert result.decisions[0].status is FinalStatus.CONFIRMED
    assert result.decisions[0].metadata["final_authority"] == "alisx.decisions.decision_engine.DecisionEngine"
    assert result.attempts[0].details["engine_can_confirm"] is False


def test_bola_refuted_on_403_response(tmp_path):
    requests = [
        {"id": "a", "role": "attacker", "method": "GET", "url": "https://target.test/api/users/11111"},
        {"id": "v", "role": "victim", "method": "GET", "url": "https://target.test/api/users/22222"},
    ]
    entities = [
        {"value": "11111", "type": "numeric_id", "owner_role": "attacker", "source_request": "a", "safe_to_force": True},
        {"value": "22222", "type": "numeric_id", "owner_role": "victim", "source_request": "v", "safe_to_force": True},
    ]
    engine = AuthorizationEngine(executor=FakeExecutor(status_code=403, body="Forbidden"), evidence_store=EvidenceStore(tmp_path / "evidence"))
    result = engine.run(requests=requests, entity_warehouse=entities)
    assert result.decisions[0].status is FinalStatus.REFUTED
    assert result.decisions[0].reason == "unauthorized_status"


def test_email_path_forcing_is_not_planned_without_whitelist():
    requests = [
        {"id": "a", "role": "attacker", "method": "GET", "url": "https://target.test/api/users/a@example.com"},
        {"id": "v", "role": "victim", "method": "GET", "url": "https://target.test/api/users/v@example.com"},
    ]
    entities = [
        {"value": "a@example.com", "type": "email", "owner_role": "attacker", "source_request": "a", "safe_to_force": False},
        {"value": "v@example.com", "type": "email", "owner_role": "victim", "source_request": "v", "safe_to_force": False},
    ]
    assert AuthorizationEngine().plan(requests=requests, entity_warehouse=entities) == []


def test_bfla_probe_for_high_state_capability_and_refuted_on_sanitized_response(tmp_path):
    requests = [
        {"id": "admin_export", "role": "victim", "method": "GET", "url": "https://target.test/admin/export/users"},
    ]
    graph = {
        "identities": [{"role": "attacker", "observed_capabilities": ["view_settings"]}],
        "capabilities": [
            {"label": "export_users", "roles": ["admin"], "endpoints": ["https://target.test/admin/export/users"], "high_value": True}
        ],
    }
    engine = AuthorizationEngine(executor=FakeExecutor(status_code=200, body="{}"), evidence_store=EvidenceStore(tmp_path / "evidence"))
    probes = engine.plan(requests=requests, state_capability_graph=graph)
    assert probes
    assert probes[0].probe_type is AuthorizationProbeType.ADMIN_CAPABILITY_LEAK
    result = engine.run(requests=requests, state_capability_graph=graph)
    assert result.decisions[0].status is FinalStatus.REFUTED
    assert result.decisions[0].reason in {"empty_response", "sanitized_response"}


def test_blocked_executor_never_becomes_confirmed():
    requests = [
        {"id": "a", "role": "attacker", "method": "GET", "url": "https://target.test/api/wallet/wallet_a"},
        {"id": "v", "role": "victim", "method": "GET", "url": "https://target.test/api/wallet/wallet_v"},
    ]
    entities = [
        {"value": "wallet_a", "type": "wallet_id", "owner_role": "attacker", "source_request": "a", "safe_to_force": True},
        {"value": "wallet_v", "type": "wallet_id", "owner_role": "victim", "source_request": "v", "safe_to_force": True},
    ]
    result = AuthorizationEngine(executor=BlockedExecutor()).run(requests=requests, entity_warehouse=entities)
    assert result.decisions[0].status is FinalStatus.BLOCKED_BY_SAFETY


def test_public_object_access_is_refuted_not_confirmed(tmp_path):
    requests = [
        {"id": "a", "role": "attacker", "method": "GET", "url": "https://target.test/api/profiles/user_a"},
        {"id": "v", "role": "victim", "method": "GET", "url": "https://target.test/api/profiles/user_v"},
    ]
    entities = [
        {"value": "user_a", "type": "user_id", "owner_role": "attacker", "source_request": "a", "safe_to_force": True},
        {"value": "user_v", "type": "user_id", "owner_role": "victim", "source_request": "v", "safe_to_force": True},
    ]
    engine = AuthorizationEngine(
        executor=FakeExecutor(status_code=200, body='{"id":"user_v","public":true,"displayName":"victim"}'),
        evidence_store=EvidenceStore(tmp_path / "evidence"),
    )
    result = engine.run(requests=requests, entity_warehouse=entities)
    assert result.decisions[0].status is FinalStatus.REFUTED
    assert result.decisions[0].reason == "public_object_not_authorization_bypass"


def test_no_owner_or_capability_marker_stays_inconclusive(tmp_path):
    requests = [
        {"id": "a", "role": "attacker", "method": "GET", "url": "https://target.test/api/wallet/wallet_a"},
        {"id": "v", "role": "victim", "method": "GET", "url": "https://target.test/api/wallet/wallet_v"},
    ]
    entities = [
        {"value": "wallet_a", "type": "wallet_id", "owner_role": "attacker", "source_request": "a", "safe_to_force": True},
        {"value": "wallet_v", "type": "wallet_id", "owner_role": "victim", "source_request": "v", "safe_to_force": True},
    ]
    engine = AuthorizationEngine(
        executor=FakeExecutor(status_code=200, body='{"balance":100,"currency":"USD"}'),
        evidence_store=EvidenceStore(tmp_path / "evidence"),
    )
    result = engine.run(requests=requests, entity_warehouse=entities)
    assert result.decisions[0].status is FinalStatus.INCONCLUSIVE
    assert result.decisions[0].reason == "missing_owner_or_capability_marker"


def test_authorization_engine_plans_mass_assignment_hint_but_does_not_confirm(tmp_path):
    requests = [
        {
            "id": "update_profile",
            "role": "attacker",
            "method": "PATCH",
            "url": "https://target.test/api/profile",
            "json": {"displayName": "a", "role": "admin", "verified": True},
        }
    ]
    engine = AuthorizationEngine(executor=BlockedExecutor(), evidence_store=EvidenceStore(tmp_path / "evidence"))
    probes = engine.plan(requests=requests)
    assert any(p.probe_type is AuthorizationProbeType.MASS_ASSIGNMENT_HINT for p in probes)
    result = engine.run(requests=requests)
    assert result.decisions[0].status is FinalStatus.BLOCKED_BY_SAFETY


def test_authorization_engine_plans_bopla_hint_from_read_response():
    requests = [
        {
            "id": "profile_read",
            "role": "attacker",
            "method": "GET",
            "url": "https://target.test/api/users/user_a",
            "response_body": '{"id":"user_a","email":"a@example.test","phone":"+100"}',
        }
    ]
    probes = AuthorizationEngine().plan(requests=requests)
    assert any(p.probe_type is AuthorizationProbeType.EXCESSIVE_PROPERTY_EXPOSURE for p in probes)
