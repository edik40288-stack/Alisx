from __future__ import annotations

from alisx.core.scope import ScopeGate, ScopePolicy


def test_scope_repairs_schemeless_local_target_under_lab_max_power(monkeypatch):
    monkeypatch.setenv("ALISX_LAB_MAX_POWER", "true")
    monkeypatch.setenv("ALISX_TARGET_URL", "http://127.0.0.1:8000")
    gate = ScopeGate(ScopePolicy(require_explicit_domain_scope=True))
    decision = gate.check_url("127.0.0.1:8000/graphql")
    assert decision.allowed is True
    assert decision.checks["url"] == "http://127.0.0.1:8000/graphql"


def test_scope_repairs_relative_endpoint_under_env_target(monkeypatch):
    monkeypatch.setenv("ALISX_LAB_MAX_POWER", "true")
    monkeypatch.setenv("ALISX_TARGET_URL", "http://127.0.0.1:8000")
    decision = ScopeGate(ScopePolicy(require_explicit_domain_scope=True)).check_url("graphql")
    assert decision.allowed is True
    assert decision.checks["url"] == "http://127.0.0.1:8000/graphql"
