from alisx.graph.workflow_graph import build_workflow_graph, transition_allowed_before_preconditions


def test_withdraw_transition_requires_kyc():
    graph = build_workflow_graph(
        surface_map=[{
            "method": "POST",
            "url": "https://app.test/api/withdraw/start",
            "host": "app.test",
            "path": "/api/withdraw/start",
            "capability_candidates": ["start_withdraw"],
            "risk_class": "money_flow",
        }],
        requests=[{"role": "pre_kyc_user", "method": "POST", "url": "https://app.test/api/withdraw/start"}],
    )
    transition = next(t for t in graph["workflow_transitions"] if t["capability"] == "start_withdraw")
    assert {"authenticated", "kyc_passed", "wallet_enabled"} <= set(transition["preconditions"])
    assert transition["expected_block"] == "block_until_kyc_passed"
    assert transition_allowed_before_preconditions(transition, ["authenticated", "wallet_enabled"]) is False


def test_refund_requires_paid_state_from_existing_graph():
    graph = build_workflow_graph(
        surface_map=[],
        state_capability_graph={
            "workflow_transitions": [{
                "transition_id": "tr_refund",
                "source_state": "order_created",
                "target_state": "refund_started",
                "role": "user",
                "capability": "start_refund",
                "endpoint": "POST app.test/api/refund/start",
            }],
            "transition_hypotheses": [],
            "metrics": {},
        },
    )
    transition = graph["workflow_transitions"][0]
    assert "paid_state" in transition["preconditions"]
    assert transition["expected_block"] == "block_until_paid_state"


def test_admin_action_requires_admin_role():
    graph = build_workflow_graph(
        surface_map=[{
            "method": "POST",
            "url": "https://app.test/admin/kyc/approve",
            "host": "app.test",
            "path": "/admin/kyc/approve",
            "capability_candidates": ["approve_kyc"],
            "risk_class": "state_changing",
        }],
        requests=[{"role": "user", "method": "POST", "url": "https://app.test/admin/kyc/approve"}],
    )
    transition = next(t for t in graph["workflow_transitions"] if t["capability"] == "approve_kyc")
    assert "admin_role" in transition["preconditions"]
    assert transition["expected_block"] == "block_non_admin"
    assert graph["important_workflow_missing_preconditions"] == []


def test_each_important_workflow_has_preconditions():
    graph = build_workflow_graph(
        surface_map=[
            {"method": "POST", "url": "https://app.test/api/withdraw/start", "path": "/api/withdraw/start", "capability_candidates": ["start_withdraw"], "risk_class": "money_flow"},
            {"method": "POST", "url": "https://app.test/admin/users/export", "path": "/admin/users/export", "capability_candidates": ["export_users"], "risk_class": "state_changing"},
            {"method": "GET", "url": "https://app.test/api/wallet", "path": "/api/wallet", "capability_candidates": ["view_wallet"], "risk_class": "sensitive_read"},
        ],
        requests=[
            {"role": "user", "method": "POST", "url": "https://app.test/api/withdraw/start"},
            {"role": "admin", "method": "POST", "url": "https://app.test/admin/users/export"},
            {"role": "user", "method": "GET", "url": "https://app.test/api/wallet"},
        ],
    )
    assert graph["important_workflow_missing_preconditions"] == []
    assert all(t["preconditions"] for t in graph["workflow_transitions"])
