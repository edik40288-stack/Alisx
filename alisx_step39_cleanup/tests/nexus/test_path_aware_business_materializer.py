from alisx.nexus.replay.object_materializer import materialize_attack_recipes, require_materialized_foreign_object


def _env(role, url, body, op=None):
    env = {
        "role": role,
        "method": "POST",
        "url": "https://exchange.test" + url,
        "headers": {"authorization": "Bearer " + role},
        "auth_context_id": "ctx_" + role,
        "account_marker": "acct_" + role,
        "body": body,
        "object_ids": [],
    }
    if op:
        env["body"] = {"operationName": op, "query": "mutation X($input:Input!){x(input:$input){ok}}", "variables": body}
        env["graphql"] = env["body"]
    return env


def test_graphql_nested_case_uses_victim_case_and_attacker_controls():
    attacker = _env("attacker", "/gql", {"input": {"case": {"node": {"ref": "csAAA111"}}, "approval": {"bindingRef": "bdgAAA111", "actorProof": "pfAAA111"}, "client": {"stepRef": "stpAAA111"}}}, "ApproveOpaqueCase")
    victim = _env("victim", "/gql", {"input": {"case": {"node": {"ref": "csVVV999"}}, "approval": {"bindingRef": "bdgVVV999", "actorProof": "pfVVV999"}, "client": {"stepRef": "stpVVV999"}}}, "ApproveOpaqueCase")
    recipes = materialize_attack_recipes(attacker, victim, max_recipes=20)
    chosen = [r for r in recipes if (r.get("attack_recipe") or {}).get("strategy") == "graphql_path_foreign_case_own_controls"]
    assert chosen
    r = chosen[0]
    assert not require_materialized_foreign_object(r)
    wire = str(r["body"])
    assert "csVVV999" in wire
    assert "bdgAAA111" in wire
    assert "pfAAA111" in wire
    assert "stpAAA111" in wire
    assert "bdgVVV999" not in wire


def test_body_only_hold_release_uses_victim_hold_order_and_attacker_step():
    attacker = _env("attacker", "/api/v2/orders/release-hold", {"holdRef": "hldAAA111", "orderRef": "ordAAA111", "stepRef": "stpAAA111"})
    victim = _env("victim", "/api/v2/orders/release-hold", {"holdRef": "hldVVV999", "orderRef": "ordVVV999", "stepRef": "stpVVV999"})
    recipes = materialize_attack_recipes(attacker, victim, max_recipes=20)
    chosen = [r for r in recipes if (r.get("attack_recipe") or {}).get("strategy") == "body_only_foreign_hold_order_own_step"]
    assert chosen
    body = chosen[0]["body"]
    assert body["holdRef"] == "hldVVV999"
    assert body["orderRef"] == "ordVVV999"
    assert body["stepRef"] == "stpAAA111"


def test_graphql_array_policy_uses_attacker_subject_and_victim_rules():
    attacker = _env("attacker", "/gql", {"input": {"subject": {"keyRef": "akAAA111"}, "rules": [{"kind": "policy", "ref": "plcAAA111"}], "actor": {"deviceRef": "dvAAA111"}}}, "AttachRules")
    victim = _env("victim", "/gql", {"input": {"subject": {"keyRef": "akVVV999"}, "rules": [{"kind": "policy", "ref": "plcVVV999"}], "actor": {"deviceRef": "dvVVV999"}}}, "AttachRules")
    recipes = materialize_attack_recipes(attacker, victim, max_recipes=20)
    chosen = [r for r in recipes if (r.get("attack_recipe") or {}).get("strategy") == "graphql_path_foreign_rules_own_subject_actor"]
    assert chosen
    wire = str(chosen[0]["body"])
    assert "akAAA111" in wire
    assert "dvAAA111" in wire
    assert "plcVVV999" in wire
    assert "akVVV999" not in wire
