from __future__ import annotations

from alisx.planner.prioritizer import PriorityBrain, prioritize_probes


def _probe(probe_type: str, path: str, **overrides):
    base = {
        "id": f"probe-{probe_type}-{path}",
        "probe_type": probe_type,
        "actor": "attacker",
        "control_actor": "victim",
        "baseline_request": {"method": "GET", "path": path, "actor": "attacker"},
        "mutation": {},
        "expected_safe_result": "deny",
        "confirmed_conditions": [],
        "refuted_conditions": [],
        "evidence_required": [],
        "risk": "read_only",
        "status": "EXECUTABLE",
        "metadata": {},
    }
    base.update(overrides)
    return base


def test_wallet_bola_is_prioritized_above_static_asset():
    wallet_bola = _probe(
        "forced_owner",
        "/api/wallet/{wallet_id}",
        mutation={"replace": {"path.wallet_id": "victim.wallet_id"}},
        confirmed_conditions=["victim_owner_marker_visible"],
        evidence_required=["owner_marker_diff"],
        metadata={"reason": "victim wallet_id can fit attacker endpoint"},
    )
    static_asset = _probe(
        "static_diff",
        "/assets/app.12345678.js",
        actor="anonymous",
        control_actor=None,
        risk="metadata",
        metadata={"public_page": True},
    )

    ordered = prioritize_probes([static_asset, wallet_bola])

    assert ordered[0]["id"] == wallet_bola["id"]
    assert ordered[0]["priority_queue"] == "high"
    assert ordered[0]["priority"] > ordered[1]["priority"]


def test_graphql_variable_probe_is_prioritized_above_login_page():
    graphql_probe = _probe(
        "graphql_variable_swap",
        "/graphql",
        baseline_request={"method": "POST", "path": "/graphql", "actor": "attacker", "graphql": True},
        mutation={"replace": {"variables.userId": "victim.user_id"}},
        confirmed_conditions=["victim_owner_marker_visible"],
    )
    login_page = _probe(
        "page_check",
        "/login",
        actor="anonymous",
        control_actor=None,
        risk="metadata",
        metadata={"public_page": True},
    )

    ordered = PriorityBrain().prioritize([login_page, graphql_probe])

    assert ordered[0]["id"] == graphql_probe["id"]
    assert "graphql_variables" in ordered[0]["priority_assessment"]["reasons"]
    assert ordered[1]["priority_queue"] == "low"


def test_nonce_only_diff_is_penalized():
    nonce_only = _probe(
        "dom_diff",
        "/app",
        metadata={"only_nonce_diff": True},
        only_nonce_diff=True,
    )
    wallet_bola = _probe(
        "forced_owner",
        "/api/wallet/{wallet_id}",
        mutation={"replace": {"path.wallet_id": "victim.wallet_id"}},
        confirmed_conditions=["victim_owner_marker_visible"],
    )

    ordered = prioritize_probes([nonce_only, wallet_bola])

    assert ordered[-1]["id"] == nonce_only["id"]
    assert ordered[-1]["priority_queue"] == "low"
    assert "nonce_only_diff" in ordered[-1]["priority_assessment"]["reasons"]


def test_top_twenty_prefers_high_value_safe_low_noise_probes():
    probes = []
    for i in range(25):
        probes.append(
            _probe(
                "forced_owner",
                f"/api/wallet/{{wallet_id}}/{i}",
                id=f"wallet-{i}",
                mutation={"replace": {"path.wallet_id": f"victim.wallet_{i}"}},
                confirmed_conditions=["victim_owner_marker_visible"],
            )
        )
    for i in range(25):
        probes.append(
            _probe(
                "static_diff",
                f"/assets/chunk-{i}.js",
                id=f"static-{i}",
                control_actor=None,
                metadata={"only_nonce_diff": True},
            )
        )

    top = PriorityBrain().top(probes, limit=20)

    assert len(top) == 20
    assert all("wallet" in p["id"] for p in top)
    assert all(p["priority_queue"] == "high" for p in top)
