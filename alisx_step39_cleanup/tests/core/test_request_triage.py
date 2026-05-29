from __future__ import annotations

from alisx.core.request_triage import TriageBucket, triage_request
from alisx.capture.request_collector import collect_requests


def test_telemetry_goes_to_drop():
    t = triage_request("https://target/v1/traces", "POST", {"content-type": "application/json"}, {"span": "x"})
    assert t.bucket == TriageBucket.DROP
    assert t.hard_noise


def test_state_changing_business_request_is_keep():
    t = triage_request("https://target/api/orders/123/approve", "POST", {"authorization": "x"}, {"order_id": 123, "status": "approved"})
    assert t.bucket == TriageBucket.KEEP
    assert t.state_changing
    assert t.has_object_hint


def test_chain_crumb_is_shadow_not_deleted():
    t = triage_request("https://target/auth/callback?state=abc&next=/dashboard", "GET", {}, None)
    assert t.bucket == TriageBucket.SHADOW
    assert t.chain_support


def test_collect_requests_emits_three_buckets_metrics():
    out = collect_requests([
        {"request": {"method": "POST", "url": "https://t/api/orders/123/approve", "headers": {"authorization": "x"}, "body": {"order_id": 123}}},
        {"request": {"method": "GET", "url": "https://t/auth/callback?state=x", "headers": {}, "body": None}},
        {"request": {"method": "POST", "url": "https://t/v1/traces", "headers": {"content-type": "application/json"}, "body": {"span": "x"}}},
    ])
    assert out["metrics"]["triage_buckets"] == {"KEEP": 1, "SHADOW": 1, "DROP": 1}
