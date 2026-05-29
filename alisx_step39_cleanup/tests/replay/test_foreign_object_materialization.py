from alisx.nexus.replay.object_materializer import materialize_foreign_object, require_materialized_foreign_object
from alisx.nexus.route_memory_replay import build_route_replay_plan


def test_materializes_victim_id_into_body_not_metadata_only():
    attacker = {
        "method": "POST",
        "url": "http://target.local/api/withdrawals",
        "target_host": "target.local",
        "role": "attacker",
        "auth_context_id": "auth_attacker",
        "headers": {"Authorization": "Bearer attacker", "Content-Type": "application/json"},
        "body": {"from_wallet_id": "1001", "amount": 10},
        "object_ids": [{"path": "body.from_wallet_id", "value": "1001"}],
        "source_capture_id": "a1",
        "expected_behavior": {"deny_expected": False},
    }
    victim = {
        **attacker,
        "role": "victim",
        "auth_context_id": "auth_victim",
        "headers": {"Authorization": "Bearer victim", "Content-Type": "application/json"},
        "body": {"from_wallet_id": "2002", "amount": 10},
        "object_ids": [{"path": "body.from_wallet_id", "value": "2002"}],
        "source_capture_id": "v1",
    }
    replay = materialize_foreign_object(attacker, victim)
    assert replay["body"]["from_wallet_id"] == "2002"
    assert replay["object_ids"][0]["value"] == "2002"
    assert replay["materialized_foreign_object"] is True
    assert require_materialized_foreign_object(replay) == ""


def test_materializes_victim_id_into_url_path():
    attacker = {
        "method": "PATCH", "url": "http://target.local/api/security/api-keys/3001/permissions",
        "target_host": "target.local", "role": "attacker", "auth_context_id": "auth_attacker",
        "headers": {"Authorization":"Bearer attacker"}, "body": {"permissions":["read"]},
        "object_ids": [{"path":"url.path.api_key_id", "value":"3001"}], "source_capture_id":"a2", "expected_behavior": {}
    }
    victim = {**attacker, "role":"victim", "auth_context_id":"auth_victim", "url":"http://target.local/api/security/api-keys/4002/permissions", "object_ids":[{"path":"url.path.api_key_id", "value":"4002"}], "source_capture_id":"v2"}
    replay = materialize_foreign_object(attacker, victim)
    assert "/4002/" in replay["url"]
    assert "/3001/" not in replay["url"]
    assert replay["materialized_foreign_object"] is True


def test_route_plan_sends_metadata_only_replay_to_repair():
    attacker = {"method":"GET", "url":"http://target.local/api/me", "target_host":"target.local", "role":"attacker", "auth_context_id":"a", "headers":{"Authorization":"Bearer a"}, "source_capture_id":"a", "expected_behavior":{"deny_expected":False}}
    victim = {"method":"GET", "url":"http://target.local/api/me", "target_host":"target.local", "role":"victim", "auth_context_id":"v", "headers":{"Authorization":"Bearer v"}, "source_capture_id":"v", "expected_behavior":{"deny_expected":False}}
    for e in (attacker, victim):
        e["paired_route_id"] = "GET target.local/api/me"
    plan = build_route_replay_plan([attacker, victim])
    assert plan["plans"] == []
    assert plan["repair_queue"]
    assert plan["repair_queue"][0]["repair_reason"] == "foreign_object_materialization_failed"
