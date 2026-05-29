from alisx.graph.capability_graph import build_capability_graph


def test_high_value_endpoint_gets_capability_label():
    graph = build_capability_graph(
        surface_map=[
            {
                "method": "GET",
                "url": "https://app.test/api/wallet/wallet_123",
                "host": "app.test",
                "path": "/api/wallet/{wallet_id}",
                "auth_required": True,
                "risk_class": "sensitive_read",
                "source": "capture",
                "capability_candidates": [],
            }
        ],
        requests=[{"role": "user", "method": "GET", "url": "https://app.test/api/wallet/wallet_123"}],
    )
    assert "view_wallet" in graph["endpoint_to_capability"]["GET app.test/api/wallet/wallet_123"]
    assert any(edge["capability"] == "view_wallet" and edge["role"] == "user" for edge in graph["capability_edges"])
    assert graph["high_value_unlabeled_endpoints"] == []


def test_role_differential_is_built_for_observed_capabilities():
    graph = build_capability_graph(
        surface_map=[
            {
                "method": "GET",
                "url": "https://app.test/api/wallet",
                "host": "app.test",
                "path": "/api/wallet",
                "capability_candidates": ["view_wallet"],
                "risk_class": "sensitive_read",
            },
            {
                "method": "POST",
                "url": "https://app.test/admin/kyc/approve",
                "host": "app.test",
                "path": "/admin/kyc/approve",
                "capability_candidates": ["approve_kyc"],
                "risk_class": "state_changing",
            },
        ],
        requests=[
            {"role": "user", "method": "GET", "url": "https://app.test/api/wallet"},
            {"role": "admin", "method": "POST", "url": "https://app.test/admin/kyc/approve"},
        ],
    )
    assert graph["role_capabilities"]["user"]
    assert graph["role_capabilities"]["admin"]
    assert any(
        diff["baseline_role"] == "user"
        and diff["compared_role"] == "admin"
        and "approve_kyc" in diff["extra_capabilities"]
        for diff in graph["role_differentials"]
    )


def test_admin_like_endpoint_marked_high_risk():
    graph = build_capability_graph(
        surface_map=[
            {
                "method": "GET",
                "url": "https://app.test/admin/debug",
                "host": "app.test",
                "path": "/admin/debug",
                "admin_debug_source_map_candidate": True,
                "risk_class": "read_only",
                "capability_candidates": [],
            }
        ],
        requests=[{"role": "user", "method": "GET", "url": "https://app.test/admin/debug"}],
    )
    admin_edges = [edge for edge in graph["capability_edges"] if edge["capability"] == "access_admin_like_path"]
    assert admin_edges
    assert all(edge["high_risk"] for edge in admin_edges)
