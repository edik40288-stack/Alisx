from alisx.nexus.replay.object_materializer import materialize_attack_recipes, require_materialized_foreign_object


def _env(role, method, url, body, account):
    return {
        "method": method,
        "url": url,
        "role": role,
        "auth_context_id": f"auth_{role}",
        "headers": {"Authorization": f"Bearer {role}-token", "Content-Type": "application/json"},
        "body": body,
        "source_capture_id": f"cap_{role}",
        "account_marker": account,
        "target_host": "lab.local",
    }


def test_withdraw_confused_deputy_uses_victim_quote_with_attacker_controls():
    attacker = _env("attacker", "POST", "http://lab.local/api/withdrawal/quotes/q_att_001/submit", {"beneficiary_id": "ben_att_001", "challenge_id": "chal_att_001"}, "acct_attacker")
    victim = _env("victim", "POST", "http://lab.local/api/withdrawal/quotes/q_vic_999/submit", {"beneficiary_id": "ben_vic_999", "challenge_id": "chal_vic_999"}, "acct_victim")
    recipes = materialize_attack_recipes(attacker, victim)
    assert recipes
    mixed = next(r for r in recipes if r["attack_recipe"]["strategy"] == "foreign_path_own_body_controls")
    assert require_materialized_foreign_object(mixed) == ""
    assert "/q_vic_999/submit" in mixed["url"]
    assert mixed["body"] == {"beneficiary_id": "ben_att_001", "challenge_id": "chal_att_001"}


def test_api_key_template_confusion_uses_own_key_with_victim_template():
    attacker = _env("attacker", "PATCH", "http://lab.local/api/security/api-keys/key_att_001/policy", {"scope_template_id": "tmpl_att_viewonly"}, "acct_attacker")
    victim = _env("victim", "PATCH", "http://lab.local/api/security/api-keys/key_vic_999/policy", {"scope_template_id": "tmpl_vic_withdraw_admin"}, "acct_victim")
    recipes = materialize_attack_recipes(attacker, victim)
    mixed = next(r for r in recipes if r["attack_recipe"]["strategy"] == "own_resource_foreign_policy_template")
    assert require_materialized_foreign_object(mixed) == ""
    assert "/key_att_001/policy" in mixed["url"]
    assert mixed["body"] == {"scope_template_id": "tmpl_vic_withdraw_admin"}


def test_materializer_never_replaces_plain_api_route_segment():
    attacker = _env("attacker", "PATCH", "http://lab.local/api/security/api-keys/key_att_001/policy", {"scope_template_id": "tmpl_att_viewonly"}, "acct_attacker")
    victim = _env("victim", "PATCH", "http://lab.local/api/security/api-keys/key_vic_999/policy", {"scope_template_id": "tmpl_vic_withdraw_admin"}, "acct_victim")
    recipes = materialize_attack_recipes(attacker, victim)
    assert all("http://lab.local/api/security/" in r["url"] for r in recipes)
    assert all("http://lab.local/key_" not in r["url"] for r in recipes)
