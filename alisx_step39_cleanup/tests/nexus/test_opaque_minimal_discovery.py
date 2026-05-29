from alisx.nexus.route_inference import infer_endpoint_template, route_key, looks_like_opaque_id
from alisx.nexus.route_memory_replay import build_route_replay_plan

A_ULID = "01J8Z7M4QY8N2P6R3T0AABCDE1"
V_ULID = "01J8Z7M4QY8N2P6R3T0VVVVVV9"
A_CHAL = "01J8Z7M4QY8N2P6R3T0CHALAA1"
V_CHAL = "01J8Z7M4QY8N2P6R3T0CHALVV9"
A_BEN = "01J8Z7M4QY8N2P6R3T0BENAAA1"
V_BEN = "01J8Z7M4QY8N2P6R3T0BENVVV9"


def env(role, url, body=None, capture="cap"):
    return {
        "method": "POST",
        "url": url,
        "target_host": "exchange.local",
        "role": role,
        "auth_context_id": f"auth_{role}",
        "headers": {"content-type": "application/json"},
        "body": body or {"ok": True},
        "source_capture_id": f"{capture}_{role}",
        "expected_behavior": {"check": "baseline", "expected_status": [200], "deny_expected": False},
    }


def test_opaque_ids_are_templated_without_semantic_prefixes():
    assert looks_like_opaque_id(A_ULID)
    a = "https://exchange.local/api/v3/withdrawal/intents/%s/approval" % A_ULID
    v = "https://exchange.local/api/v3/withdrawal/intents/%s/approval" % V_ULID
    assert infer_endpoint_template(a) == infer_endpoint_template(v)
    assert route_key(a, "POST") == route_key(v, "POST")


def test_minimal_unverified_accounts_pair_without_paired_route_id_and_materialize_real_wire():
    attacker = env(
        "attacker",
        f"https://exchange.local/api/v3/withdrawal/intents/{A_ULID}/approval",
        {"beneficiary_id": A_BEN, "challenge_id": A_CHAL, "amount": "10.00"},
        "withdraw_opaque",
    )
    victim = env(
        "victim",
        f"https://exchange.local/api/v3/withdrawal/intents/{V_ULID}/approval",
        {"beneficiary_id": V_BEN, "challenge_id": V_CHAL, "amount": "10.00"},
        "withdraw_opaque",
    )
    report = build_route_replay_plan([attacker, victim])
    assert report["metrics"]["route_replay_ready"] == 1.0
    assert report["plans"], report
    replay = report["plans"][0]["replay_envelope"]
    assert V_ULID in replay["url"]
    # Mixed confused-deputy materialization must keep attacker-owned controls.
    assert replay["body"]["beneficiary_id"] == A_BEN
    assert replay["body"]["challenge_id"] == A_CHAL
    assert replay["replay_materialization"]["wire_contains_victim_object"] is True


def test_opaque_body_ids_materialize_when_keys_are_not_obvious_id_suffixes():
    attacker = env(
        "attacker",
        f"https://exchange.local/api/v3/review/{A_ULID}/submit",
        {"case": A_ULID, "approval": A_CHAL},
        "case_opaque",
    )
    victim = env(
        "victim",
        f"https://exchange.local/api/v3/review/{V_ULID}/submit",
        {"case": V_ULID, "approval": V_CHAL},
        "case_opaque",
    )
    report = build_route_replay_plan([attacker, victim])
    assert report["plans"], report
    wires = [p["replay_envelope"] for p in report["plans"]]
    assert any(V_ULID in w["url"] or w.get("body", {}).get("case") == V_ULID for w in wires)
