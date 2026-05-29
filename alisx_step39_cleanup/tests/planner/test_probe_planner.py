from alisx.planner.probe_planner import ProbePlanner, build_probe_plans


def test_bola_hypothesis_yields_forced_owner_probe():
    hypothesis = {
        "id": "hyp_bola",
        "type": "BOLA",
        "reason": "victim wallet_id can fit attacker endpoint",
        "confidence": 0.82,
        "required_probe": "forced_owner_replay",
        "facts": [
            {"kind": "victim_entity", "type": "wallet_id", "value": "wallet_victim", "source": "response_1"},
            {"kind": "attacker_endpoint", "method": "GET", "path": "/api/wallet/{wallet_id}", "entity_slots": ["wallet_id"]},
        ],
    }
    plans = build_probe_plans([hypothesis])
    assert len(plans) == 1
    plan = plans[0]
    assert plan["status"] == "EXECUTABLE"
    assert plan["probe_type"] == "forced_owner"
    assert plan["actor"] == "attacker"
    assert plan["control_actor"] == "victim"
    assert plan["baseline_request"]["path"] == "/api/wallet/{wallet_id}"
    assert plan["mutation"]["replace"] == {"path.wallet_id": "wallet_victim"}
    assert plan["expected_safe_result"] == "deny"
    assert "victim_owner_marker_visible" in plan["confirmed_conditions"]
    assert "owner_marker_diff" in plan["evidence_required"]
    assert plan["execution_authority"] == "alisx.executor.unified_executor.UnifiedExecutor"
    assert plan["planner_can_confirm"] is False


def test_workflow_hypothesis_yields_safe_transition_probe():
    hypothesis = {
        "id": "hyp_workflow",
        "type": "workflow bypass",
        "required_probe": "precondition_bypass_replay",
        "blocked_actions": ["withdraw"],
        "facts": [{
            "kind": "workflow_transition",
            "role": "pre_kyc_user",
            "transition": "start_withdraw",
            "endpoint": "/api/withdraw/start",
            "preconditions": ["authenticated", "kyc_passed", "wallet_enabled"],
            "expected_block": "block_until_kyc_passed",
        }],
    }
    plan = ProbePlanner().plan([hypothesis])[0]
    assert plan["status"] == "EXECUTABLE"
    assert plan["probe_type"] == "safe_transition"
    assert plan["actor"] == "pre_kyc_user"
    assert plan["baseline_request"]["path"] == "/api/withdraw/start"
    assert plan["expected_safe_result"] == "block_until_kyc_passed"
    assert "transition_allowed_without_precondition" in plan["confirmed_conditions"]
    assert "blocked_by_precondition" in plan["refuted_conditions"]


def test_graphql_hypothesis_yields_variable_swap_probe():
    hypothesis = {
        "id": "hyp_gql",
        "type": "GraphQL authz",
        "required_probe": "graphql_forced_owner_replay",
        "facts": [
            {"kind": "graphql_operation", "operationName": "GetUser", "endpoint": "/graphql", "variable_keys": ["userId"]},
            {"kind": "victim_entity", "type": "user_id", "value": "user_victim"},
        ],
    }
    plan = build_probe_plans([hypothesis])[0]
    assert plan["status"] == "EXECUTABLE"
    assert plan["probe_type"] == "graphql_variable_swap"
    assert plan["baseline_request"]["graphql"] is True
    assert plan["mutation"]["replace"] == {"variables.userId": "user_victim"}
    assert plan["expected_safe_result"] == "deny_or_null_owner_scoped_data"


def test_bfla_hypothesis_yields_role_differential_probe():
    hypothesis = {
        "id": "hyp_bfla",
        "type": "BFLA",
        "required_probe": "role_differential_replay",
        "facts": [{
            "kind": "capability_edge",
            "role": "user",
            "capability": "approve_kyc",
            "endpoint": "POST /api/admin/kyc/approve",
            "condition": "authenticated",
            "high_risk": True,
        }],
    }
    plan = build_probe_plans([hypothesis])[0]
    assert plan["status"] == "EXECUTABLE"
    assert plan["probe_type"] == "role_differential"
    assert plan["actor"] == "user"
    assert plan["control_actor"] == "admin"
    assert plan["baseline_request"]["method"] == "POST"
    assert plan["baseline_request"]["path"] == "/api/admin/kyc/approve"


def test_every_hypothesis_gets_executable_plan_or_blocked_reason():
    hypotheses = [
        {"id": "hyp_unknown", "type": "unknown", "required_probe": "unknown_probe", "facts": [{"kind": "x"}]},
        {"id": "hyp_missing", "type": "BOLA", "required_probe": "forced_owner_replay", "facts": []},
    ]
    plans = build_probe_plans(hypotheses)
    assert len(plans) == 2
    for plan in plans:
        assert plan["status"] in {"EXECUTABLE", "BLOCKED"}
        if plan["status"] == "BLOCKED":
            assert plan["blocked_reason"]
            assert plan["baseline_request"] == {}
