from alisx.planner.hypothesis_engine import HypothesisEngine, build_hypotheses


def test_victim_wallet_attacker_endpoint_yields_bola_hypothesis():
    surface = [{
        "method": "GET",
        "url": "https://app.test/api/wallet/wallet_attacker",
        "path": "/api/wallet/{wallet_id}",
        "entity_slots": ["wallet_id"],
        "capability_candidates": ["view_wallet"],
        "risk_class": "read_only",
        "source": "capture",
    }]
    ownership = {
        "forced_owner_candidates": [{
            "entity_type": "wallet_id",
            "attacker_value": "wallet_attacker",
            "victim_value": "wallet_victim",
            "confidence": 0.78,
            "victim_entity": {"value": "wallet_victim", "type": "wallet_id", "owner": "victim", "source_response": "response_1"},
        }]
    }
    hyps = build_hypotheses(surface_map=surface, ownership_graph=ownership)
    assert any(h["type"] == "BOLA" and h["required_probe"] == "forced_owner_replay" for h in hyps)
    bola = next(h for h in hyps if h["type"] == "BOLA")
    assert any(f["kind"] == "victim_entity" for f in bola["facts"])
    assert any(f["kind"] == "attacker_endpoint" for f in bola["facts"])


def test_kyc_false_withdraw_transition_yields_workflow_hypothesis():
    workflow = {"workflow_transitions": [{
        "role": "pre_kyc_user",
        "transition": "start_withdraw",
        "endpoint": "/api/withdraw/start",
        "preconditions": ["authenticated", "kyc_passed", "wallet_enabled"],
        "expected_block": "block_until_kyc_passed",
    }]}
    hyps = HypothesisEngine().generate(workflow_graph=workflow)
    assert any(h["type"] == "workflow bypass" and h["required_probe"] == "precondition_bypass_replay" for h in hyps)


def test_graphql_userid_variable_with_victim_object_yields_graphql_authz_hypothesis():
    entities = [{"value": "user_victim", "type": "user_id", "owner": "victim", "safe_to_force": True, "confidence": 0.8}]
    operations = [{"operationName": "GetUser", "endpoint": "/graphql", "variables": {"userId": "user_victim"}}]
    hyps = build_hypotheses(entity_warehouse=entities, graphql_operations=operations)
    assert any(h["type"] == "GraphQL authz" and h["required_probe"] == "graphql_forced_owner_replay" for h in hyps)


def test_admin_endpoint_user_role_yields_bfla_hypothesis():
    capability = {"capability_edges": [{
        "role": "user",
        "capability": "approve_kyc",
        "endpoint": "POST /api/admin/kyc/approve",
        "condition": "authenticated",
        "high_risk": True,
    }]}
    hyps = build_hypotheses(capability_graph=capability)
    assert any(h["type"] == "BFLA" and h["required_probe"] == "role_differential_replay" for h in hyps)


def test_hypotheses_require_model_facts():
    assert build_hypotheses() == []
