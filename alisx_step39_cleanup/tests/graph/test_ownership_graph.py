from alisx.graph.ownership_graph import build_ownership_graph, find_forced_owner_candidates
from alisx.model.entity_warehouse import build_entity_warehouse


def _warehouse():
    return build_entity_warehouse([
        {"id": "atk-1", "role": "attacker", "url": "https://target.test/api/wallet/wallet_atk_1", "response_body": {"wallet_id": "wallet_atk_1", "email": "attacker@example.test", "tenant_id": "tenant_red"}},
        {"id": "vic-1", "role": "victim", "url": "https://target.test/api/wallet/wallet_vic_1", "response_body": {"wallet_id": "wallet_vic_1", "email": "victim@example.test", "tenant_id": "tenant_blue"}},
    ])


def test_ownership_graph_groups_entities_and_extracts_tenant_markers():
    graph = build_ownership_graph(entity_warehouse=_warehouse())
    assert graph["attacker_entities"]
    assert graph["victim_entities"]
    assert "tenant_blue" in graph["tenant_markers"]
    assert graph["metrics"]["ownership_edge_count"] >= 2


def test_ownership_graph_builds_safe_forced_owner_candidates_for_bola():
    candidates = find_forced_owner_candidates(entity_warehouse=_warehouse())
    wallet = next(c for c in candidates if c["entity_type"] == "wallet_id")
    assert wallet["bug_type"] == "BOLA"
    assert wallet["attacker_value"] == "wallet_atk_1"
    assert wallet["victim_value"] == "wallet_vic_1"
    assert wallet["safe_to_force"] is True
    assert all(c["entity_type"] != "email" for c in candidates)
