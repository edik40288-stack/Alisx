from __future__ import annotations

import json

from alisx.core.api_scope import discover_api_lanes, write_api_lane_report
from alisx.core.env_policy import env_host_allowed_for_target, env_target_hosts
from alisx.core.scope import ScopeGate
from alisx.pipeline.unified_pipeline import UnifiedPipeline


def test_discovered_first_party_api_hosts_become_full_lanes(monkeypatch, tmp_path):
    monkeypatch.setenv("ALISX_TARGET_URL", "https://shop.example")
    monkeypatch.setenv("ALISX_REPORTS_DIR", str(tmp_path))
    requests = [
        {"id": "page", "method": "GET", "url": "https://shop.example/app", "headers": {}},
        {"id": "api", "method": "POST", "url": "https://api.shop.example/api/checkout", "headers": {"Origin": "https://shop.example"}, "role": "attacker", "body": {"sku": "x"}},
        {"id": "gql", "method": "POST", "url": "https://graphql.shop.example/graphql", "headers": {"Referer": "https://shop.example/app"}, "json": {"query": "mutation { applyCoupon }"}},
        {"id": "noise", "method": "GET", "url": "https://google-analytics.com/collect"},
    ]

    lanes = discover_api_lanes(requests, target_url="https://shop.example")
    by_host = {x.host: x for x in lanes}

    assert "api.shop.example" in by_host
    assert "graphql.shop.example" in by_host
    assert "google-analytics.com" not in by_host
    assert by_host["api.shop.example"].state_changing == 1
    assert by_host["graphql.shop.example"].graphql >= 1

    write_api_lane_report(requests, tmp_path, target_url="https://shop.example")
    assert "api.shop.example" in env_target_hosts()
    assert env_host_allowed_for_target("graphql.shop.example") is True
    assert ScopeGate().check_url("https://api.shop.example/api/checkout").allowed is True


def test_pipeline_filter_keeps_discovered_api_lanes_and_rejects_unrelated(monkeypatch):
    monkeypatch.setenv("ALISX_TARGET_URL", "https://shop.example")
    requests = [
        {"id": "root", "method": "GET", "url": "https://shop.example/app"},
        {"id": "api", "method": "POST", "url": "https://api.shop.example/api/orders", "headers": {"Origin": "https://shop.example"}},
        {"id": "auth", "method": "POST", "url": "https://auth.shop.example/oauth/token", "headers": {"Referer": "https://shop.example/login"}},
        {"id": "evil", "method": "POST", "url": "https://api.evil.example/api/orders", "headers": {"Origin": "https://evil.example"}},
    ]

    kept = UnifiedPipeline._filter_requests_to_target(requests, "https://shop.example")
    ids = {x["id"] for x in kept}

    assert {"root", "api", "auth"}.issubset(ids)
    assert "evil" not in ids
    assert next(x for x in kept if x["id"] == "api")["api_lane"] == "api_lane:api.shop.example"


def test_active_api_discovery_mines_js_config_as_full_lane(monkeypatch, tmp_path):
    monkeypatch.setenv("ALISX_TARGET_URL", "https://shop.example")
    monkeypatch.setenv("ALISX_REPORTS_DIR", str(tmp_path))
    from alisx.core.api_scope import extract_api_candidates_from_requests, materialize_discovered_api_requests

    requests = [
        {
            "id": "appjs",
            "method": "GET",
            "url": "https://shop.example/static/app.js",
            "headers": {"content-type": "application/javascript"},
            "response_body": "window.__CONFIG__={apiUrl:'https://api.shop.example/api/v2', graphqlUrl:'https://graphql.shop.example/graphql'}; fetch('/api/profile')",
        },
        {"id": "analytics", "method": "GET", "url": "https://google-analytics.com/collect"},
    ]
    candidates = extract_api_candidates_from_requests(requests, target_url="https://shop.example")
    urls = {c.url for c in candidates}
    assert "https://api.shop.example/api/v2" in urls
    assert "https://graphql.shop.example/graphql" in urls
    assert "https://shop.example/api/profile" in urls
    assert not any("google-analytics" in c.host for c in candidates)

    synthetic = materialize_discovered_api_requests(requests, target_url="https://shop.example")
    merged = requests + synthetic
    lanes = discover_api_lanes(merged, target_url="https://shop.example")
    by_host = {x.host: x for x in lanes}
    assert by_host["api.shop.example"].active_discovery is True
    assert by_host["graphql.shop.example"].confidence >= 0.55

    kept = UnifiedPipeline._filter_requests_to_target(merged, "https://shop.example")
    kept_urls = {r.get("url") for r in kept}
    assert "https://api.shop.example/api/v2" in kept_urls
    assert "https://graphql.shop.example/graphql" in kept_urls
    assert next(r for r in kept if r.get("url") == "https://api.shop.example/api/v2")["api_lane"] == "api_lane:api.shop.example"
