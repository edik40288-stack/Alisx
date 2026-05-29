from alisx.nexus.replay.object_materializer import materialize_attack_recipes, require_materialized_foreign_object


def _gql(node, binding, actor, proof, template=None):
    variables = {
        "input": {
            "nodeId": node,
            "bindingId": binding,
            "actorId": actor,
            "actorProof": proof,
        }
    }
    if template:
        variables["input"]["templateId"] = template
    return {
        "method": "POST",
        "url": "https://exchange.test/graphql",
        "headers": {"content-type": "application/json"},
        "body": {
            "operationName": "ApproveCaseIntent",
            "query": "mutation ApproveCaseIntent($input: ApproveCaseInput!){ approveCase(input:$input){ status ownerId }}",
            "variables": variables,
        },
        "role": "attacker",
        "auth_context_id": "auth_attacker",
    }


def test_graphql_nested_confused_deputy_keeps_attacker_binding_controls():
    attacker = _gql(
        "01JGRAPHATTACKERNODE111111",
        "01JGRAPHATTACKERBIND222222",
        "acct_attacker_01",
        "proof_attacker_fresh_01",
    )
    victim = _gql(
        "01JGRAPHVICTIMNODE9999999",
        "01JGRAPHVICTIMBIND8888888",
        "acct_victim_02",
        "proof_victim_stale_02",
    )

    recipes = materialize_attack_recipes(attacker, victim, max_recipes=12)
    selected = [r for r in recipes if r.get("attack_recipe", {}).get("strategy") == "graphql_foreign_node_own_binding"]
    assert selected, [r.get("attack_recipe", {}).get("strategy") for r in recipes]
    env = selected[0]
    assert require_materialized_foreign_object(env) == ""
    inp = env["body"]["variables"]["input"]
    assert inp["nodeId"] == "01JGRAPHVICTIMNODE9999999"
    assert inp["bindingId"] == "01JGRAPHATTACKERBIND222222"
    assert inp["actorId"] == "acct_attacker_01"
    assert inp["actorProof"] == "proof_attacker_fresh_01"
    assert env["replay_materialization"]["wire_contains_victim_object"] is True


def test_graphql_body_only_is_promoted_to_graphql_view_for_nested_mutation():
    attacker = _gql("node_attacker_12345", "bind_attacker_12345", "actor_attacker", "proof_attacker")
    victim = _gql("node_victim_99999", "bind_victim_99999", "actor_victim", "proof_victim")
    # Simulate capture path that has only raw HTTP body, no separate graphql field.
    attacker.pop("graphql", None)
    victim.pop("graphql", None)
    recipes = materialize_attack_recipes(attacker, victim, max_recipes=12)
    assert any(r.get("body", {}).get("variables", {}).get("input", {}).get("nodeId") == "node_victim_99999" for r in recipes)


def test_graphql_policy_template_can_be_victim_owned_while_actor_stays_attacker():
    attacker = _gql("node_attacker_12345", "bind_attacker_12345", "actor_attacker", "proof_attacker", template="tmpl_attacker_low")
    victim = _gql("node_victim_99999", "bind_victim_99999", "actor_victim", "proof_victim", template="tmpl_victim_admin")
    recipes = materialize_attack_recipes(attacker, victim, max_recipes=12)
    selected = [r for r in recipes if r.get("attack_recipe", {}).get("strategy") == "graphql_foreign_policy_own_actor"]
    assert selected
    inp = selected[0]["body"]["variables"]["input"]
    assert inp["templateId"] == "tmpl_victim_admin"
    assert inp["actorId"] == "actor_attacker"
