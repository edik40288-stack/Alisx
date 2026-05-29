from __future__ import annotations

from alisx.engines.workflow.engine import WorkflowEngine, WorkflowProbeType


def _req(role: str, method: str, url: str, body: dict | None = None, response: dict | None = None):
    return {
        "role": role,
        "capture_role": role,
        "method": method,
        "url": f"http://shop.local{url}",
        "body": body or {},
        "response_body": response or {},
    }


def test_blind_business_context_inferred_from_raw_traffic(monkeypatch):
    monkeypatch.setenv("ALISX_LAB_MAX_POWER", "true")
    requests = [
        _req("attacker", "GET", "/api/me", response={"id": "attacker-1", "verified": False, "kyc_passed": False, "email_verified": False, "onboarding_completed": False, "role": "user"}),
        _req("victim", "GET", "/api/me", response={"id": "victim-9", "verified": True, "kyc_passed": True, "email_verified": True, "onboarding_completed": True, "role": "verified_user"}),
        _req("attacker", "GET", "/api/products/sku-100", response={"id": "sku-100", "price": 10000, "requires_verified_checkout": True, "max_discount_pct": 50}),
        _req("attacker", "POST", "/api/coupon/preview", body={"cart_id": "cart-a", "coupon": "SAVE50"}, response={"cart_id": "cart-a", "discount_pct": 50, "max_discount_pct": 50}),
        _req("attacker", "PATCH", "/api/cart/cart-a/discount", body={"cart_id": "cart-a", "discount_pct": 100}, response={"id": "cart-a", "owner_id": "attacker-1", "discount_pct": 100, "total": 0, "status": "discount_applied"}),
        _req("attacker", "POST", "/api/checkout/confirm", body={"cart_id": "cart-a"}, response={"id": "order-a", "owner_id": "attacker-1", "status": "paid", "total": 0, "discount_pct": 100, "verified_required": True, "verified": False, "checkout_accepted": True}),
    ]
    surface = [
        {"method": "PATCH", "url": "http://shop.local/api/cart/cart-a/discount", "path": "/api/cart/cart-a/discount"},
        {"method": "POST", "url": "http://shop.local/api/checkout/confirm", "path": "/api/checkout/confirm"},
    ]
    probes = WorkflowEngine().plan(surface_map=surface, state_capability_graph={}, requests=requests)
    by_url = {p.request["url"]: p for p in probes}
    discount = by_url["http://shop.local/api/cart/cart-a/discount"]
    checkout = by_url["http://shop.local/api/checkout/confirm"]

    assert discount.probe_type == WorkflowProbeType.LIMIT_BYPASS
    assert discount.request["method"] == "PATCH"
    assert discount.observed_result["limit_exceeded"] is True
    assert discount.observed_result["max_discount_pct"] == 50
    assert discount.observed_result["discount_pct"] == 100

    assert checkout.request["method"] == "POST"
    assert checkout.observed_result["verified"] is False
    assert checkout.observed_result["verified_required"] is True
    assert checkout.observed_result["checkout_accepted"] is True
    assert checkout.observed_result["repeatability"] == 2
