from alisx.engines.workflow.engine import _enrich_business_context


def test_discount_policy_does_not_leak_to_unrelated_approval_endpoint():
    requests = [
        {
            "role": "attacker",
            "method": "PATCH",
            "url": "https://shop.local/api/cart/c1/discount",
            "body": {"discount_pct": 100},
            "response_body": {"discount_pct": 100, "max_discount_pct": 50, "limit_exceeded": True},
        },
        {
            "role": "attacker",
            "method": "POST",
            "url": "https://shop.local/api/orders/100/approve",
            "body": {"order_id": 100, "approve": True},
            "response_body": {"id": 100, "owner_id": "victim", "status": "approved", "success": True},
        },
    ]
    enriched = _enrich_business_context(requests)
    approval = next(r for r in enriched if r["url"].endswith("/api/orders/100/approve"))
    observed = approval.get("observed_result", {})
    assert observed.get("max_discount_pct") is None
    assert observed.get("limit_exceeded") is None
    assert observed.get("checkout_accepted") is None
