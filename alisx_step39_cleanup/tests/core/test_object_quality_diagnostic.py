from __future__ import annotations

from alisx.nexus.object_tracker.engine import _diagnostic


def test_object_quality_diagnostic_counts_binding_strength():
    data = {
        "request_count": 3,
        "objects": [
            {"object_id": "123", "object_type": "order", "owner_actor_id": "victim", "tenant_id": "org1", "lifecycle_state": "approved", "visibility": "private", "endpoints": ["/api/orders/123"]},
            {"object_id": "999", "object_type": "order", "owner_role": "unknown", "visibility": "unknown", "endpoints": ["/api/orders"]},
        ],
        "ownership_links": [{"object_key": "order:123"}],
        "visibility_matrix": [{"object_key": "order:123", "roles_seen": ["attacker", "victim"], "risk_hint": "cross_role"}],
        "lifecycle_events": [{"object_key": "order:123"}],
    }
    d = _diagnostic(data)
    assert d["object_count"] == 2
    assert d["objects_with_owner"] == 1
    assert d["objects_with_tenant_or_workspace"] == 1
    assert d["objects_with_lifecycle_state"] == 1
    assert d["risk_visibility_rows"] == 1
    assert d["confidence_buckets"]["STRONG"] == 1
