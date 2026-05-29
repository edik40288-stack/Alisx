from alisx.model.state_capability_graph import build_state_capability_graph
from alisx.graph.capability_graph import build_capability_graph
from alisx.graph.workflow_graph import build_workflow_graph
from alisx.graph.ownership_graph import build_ownership_graph


def _surface():
    return [
        {
            "method": "GET",
            "url": "https://target.test/api/wallet/123",
            "host": "target.test",
            "path": "/api/wallet/123",
            "capability_candidates": ["view_wallet"],
            "risk_class": "sensitive_read",
            "graphql_endpoint": False,
        },
        {
            "method": "GET",
            "url": "https://target.test/admin/debug",
            "host": "target.test",
            "path": "/admin/debug",
            "capability_candidates": [],
            "risk_class": "read_only",
            "admin_debug_source_map_candidate": True,
        },
        {
            "method": "POST",
            "url": "https://target.test/graphql",
            "host": "target.test",
            "path": "/graphql",
            "capability_candidates": ["graphql_operation"],
            "risk_class": "state_changing",
            "graphql_endpoint": True,
        },
    ]


def _requests():
    return [
        {"id": "a1", "role": "attacker", "method": "GET", "url": "https://target.test/api/wallet/123", "response_body": {"walletId": "wallet_a1", "balance": 1}},
        {"id": "v1", "role": "victim", "method": "GET", "url": "https://target.test/admin/debug", "response_body": {"userId": "user_v1"}},
        {"id": "v2", "role": "victim", "method": "POST", "url": "https://target.test/graphql", "body": {"operationName": "GetPortfolioHistory", "query": "query GetPortfolioHistory { wallet { id } }", "variables": {"walletId": "wallet_v1"}}},
    ]


def test_state_capability_graph_maps_high_value_endpoints_and_roles():
    graph = build_state_capability_graph(
        surface_map=_surface(),
        entity_warehouse=[
            {"value": "wallet_a1", "type": "wallet_id", "owner_role": "attacker", "safe_to_force": True, "sensitive_class": "financial_object"},
            {"value": "wallet_v1", "type": "wallet_id", "owner_role": "victim", "safe_to_force": True, "sensitive_class": "financial_object"},
        ],
        graphql_operations=[{"role": "victim", "endpoint": "https://target.test/graphql", "operationName": "GetPortfolioHistory", "kind": "query", "query": "query GetPortfolioHistory { wallet { id } }"}],
        identity_profiles=[{"profile": "attacker", "role": "attacker"}, {"profile": "victim", "role": "victim"}],
        requests=_requests(),
    )
    labels = {c["label"] for c in graph["capabilities"]}
    assert "view_wallet" in labels
    assert "access_admin_like_path" in labels
    assert "access_graphql_wallet" in labels
    assert any(i["role"] == "attacker" and i["observed_capabilities"] for i in graph["identities"])
    assert any(i["role"] == "victim" and i["observed_capabilities"] for i in graph["identities"])
    assert graph["transition_hypotheses"]
    assert graph["endpoint_to_capability"]


def test_graph_wrappers_expose_canonical_views():
    cap = build_capability_graph(surface_map=_surface(), requests=_requests())
    workflow = build_workflow_graph(surface_map=_surface(), identity_profiles=[{"role": "attacker"}], requests=_requests())
    ownership = build_ownership_graph(entity_warehouse=[{"value": "wallet_v1", "type": "wallet_id", "owner_role": "victim", "safe_to_force": True}])
    assert cap["capabilities"]
    assert workflow["transition_hypotheses"]
    assert ownership["ownership_edges"][0]["relation"] == "owns_entity"
