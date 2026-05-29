from __future__ import annotations

import os
from alisx.nexus.task_lifecycle import bind_session_context, recover_wire_request
from alisx.verification.door_model import Door, DoorBudget, DoorCampaignPolicy
from alisx.verification.keyring import KeyringGenerator


def test_protected_shadow_route_binds_same_origin_actor_session_not_exact_path():
    env = {
        "method": "GET",
        "url": "http://127.0.0.1:8000/api/shadow/tenant-settings?alias=vc-prod-shadow&token=prev-manual",
        "role": "attacker",
        "headers": {},
    }
    captured = {
        "method": "GET",
        "url": "http://127.0.0.1:8000/profile",
        "role": "attacker",
        "capture_role": "attacker",
        "headers": {
            "Cookie": "lab_session=abc; other=1",
            "X-Tenant-Ctx": "tenant-a",
            "X-Remember-Hint": "remember-a",
            "Authorization": "Bearer live-token",
            "Content-Type": "application/json",
        },
        "auth_context_id": "auth-attacker",
        "fresh_session": True,
    }
    bound = bind_session_context(env, {"path:/profile": [captured]})
    assert bound["session_binding_status"] == "bound_from_capture"
    assert bound["headers"]["Cookie"].startswith("lab_session=abc")
    assert bound["headers"]["Authorization"] == "Bearer live-token"
    assert bound["headers"]["X-Tenant-Ctx"] == "tenant-a"
    assert bound["headers"]["X-Remember-Hint"] == "remember-a"


def test_body_mutation_preserves_shape_and_does_not_create_missing_fields():
    env = {
        "method": "POST",
        "url": "http://127.0.0.1:8000/api/orders/123",
        "role": "attacker",
        "target_mutations": {"items.0.qty": 2, "missing.deep.field": "bad"},
    }
    captured = {
        "method": "POST",
        "url": "http://127.0.0.1:8000/api/orders/123",
        "role": "attacker",
        "headers": {
            "Cookie": "lab_session=abc",
            "X-Tenant-Ctx": "tenant-a",
            "X-Remember-Hint": "remember-a",
            "Content-Type": "application/json",
        },
        "json": {"items": [{"qty": 1, "sku": "A"}], "owner_id": "own-1"},
        "auth_context_id": "auth-attacker",
    }
    out = recover_wire_request(env, {"method_path:POST:/api/orders/123": [captured], "path:/api/orders/123": [captured]})
    assert out["json"]["items"][0]["qty"] == 2
    assert "missing" not in out["json"]
    assert out["headers"]["Content-Type"] == "application/json"
    assert out["headers"]["Cookie"].startswith("lab_session=abc")


def test_door_max_power_generates_semantic_shape_preserving_keys(monkeypatch):
    monkeypatch.setenv("ALISX_LAB_MAX_POWER", "true")
    monkeypatch.delenv("ALISX_PIPELINE_DRY_RUN", raising=False)
    policy = DoorCampaignPolicy.from_env()
    assert policy.enabled is True
    assert policy.budget.min_mutations_per_door >= 7
    assert policy.budget.max_mutations_per_door >= 25
    assert policy.budget.max_total_attempts >= 5000
    door = Door(
        door_id="door_test",
        family="object_access",
        state="VICTIM_OBJECT_ACCESS",
        method="POST",
        path="/api/orders/own-1",
        request={
            "method": "POST",
            "url": "http://127.0.0.1:8000/api/orders/own-1",
            "role": "attacker",
            "headers": {"Cookie": "lab_session=abc", "X-Tenant-Ctx": "tenant-a", "X-Remember-Hint": "remember-a", "Content-Type": "application/json"},
            "json": {"owner_id": "own-1", "items": [{"item_id": "own-item", "qty": 1}], "isVerified": False, "amount": 10},
        },
        budget=DoorBudget.from_env(),
    )
    keys = KeyringGenerator().generate(door, {"victim_id": "victim-9", "attacker_cookie": "lab_session=abc"})
    names = {k.name for k in keys}
    assert {"nested_owner_object_swap", "array_item_object_swap", "existing_boolean_privilege_flip", "existing_numeric_boundary_probe", "preserve_session_role_hint"}.issubset(names)
    nested = next(k for k in keys if k.name == "nested_owner_object_swap").request
    assert nested["json"]["owner_id"] == "victim-9"
    assert nested["headers"]["Cookie"] == "lab_session=abc"
    boolean = next(k for k in keys if k.name == "existing_boolean_privilege_flip").request
    assert boolean["json"]["isVerified"] is True
    numeric = next(k for k in keys if k.name == "existing_numeric_boundary_probe").request
    assert numeric["json"]["amount"] == 11


def test_target_mutation_never_changes_auth_or_session_body_fields():
    env = {
        "method": "POST",
        "url": "http://127.0.0.1:8000/api/orders/123",
        "role": "attacker",
        "target_mutations": {
            "items.0.qty": 2,
            "missing.deep.field": "bad",
            "token": "CHANGED",
            "session.token": "CHANGED",
            "auth_context": "CHANGED",
        },
    }
    captured = {
        "method": "POST",
        "url": "http://127.0.0.1:8000/api/orders/123",
        "role": "attacker",
        "headers": {
            "Cookie": "lab_session=abc",
            "Authorization": "Bearer live-token",
            "X-Tenant-Ctx": "tenant-a",
            "X-Remember-Hint": "remember-a",
            "Content-Type": "application/json",
        },
        "json": {
            "items": [{"qty": 1, "sku": "A"}],
            "owner_id": "own-1",
            "token": "DO_NOT_MUTATE",
            "session": {"token": "KEEP"},
            "auth_context": "KEEP_AUTH",
        },
        "auth_context_id": "auth-attacker",
    }
    out = recover_wire_request(env, {"method_path:POST:/api/orders/123": [captured], "path:/api/orders/123": [captured]})
    assert out["json"]["items"][0]["qty"] == 2
    assert out["json"]["token"] == "DO_NOT_MUTATE"
    assert out["json"]["session"]["token"] == "KEEP"
    assert out["json"]["auth_context"] == "KEEP_AUTH"
    assert "missing" not in out["json"]


def test_form_mutation_is_shape_preserving_and_does_not_add_token_fields():
    env = {
        "method": "POST",
        "url": "http://127.0.0.1:8000/api/form-submit",
        "role": "attacker",
        "target_mutations": {"amount": "99", "csrf_token": "bad", "missing": "bad"},
    }
    captured = {
        "method": "POST",
        "url": "http://127.0.0.1:8000/api/form-submit",
        "role": "attacker",
        "headers": {
            "Cookie": "lab_session=abc",
            "X-Tenant-Ctx": "tenant-a",
            "X-Remember-Hint": "remember-a",
            "Content-Type": "application/x-www-form-urlencoded",
        },
        "body": "amount=10&csrf_token=KEEP&note=ok",
        "auth_context_id": "auth-attacker",
    }
    out = recover_wire_request(env, {"method_path:POST:/api/form-submit": [captured], "path:/api/form-submit": [captured]})
    assert "amount=99" in out["body"]
    assert "csrf_token=KEEP" in out["body"]
    assert "missing=" not in out["body"]
