from __future__ import annotations

import json

from alisx.core.env_policy import env_target_hosts
from alisx.core.scope import ScopeGate
from alisx.core.target_filter import filter_envelopes_to_target


def test_env_target_redirect_hosts_expand_scope(monkeypatch):
    monkeypatch.setenv("ALISX_LAB_MAX_POWER", "true")
    monkeypatch.setenv("ALISX_TARGET_URL", "https://old.example")
    monkeypatch.setenv("ALISX_TARGET_REDIRECT_HOSTS", "https://new.example")

    decision = ScopeGate().check_url("https://new.example/api/me")

    assert decision.allowed is True
    assert "new.example" in decision.checks["env_target_hosts"]


def test_redirect_scope_report_is_respected(monkeypatch, tmp_path):
    reports = tmp_path / "reports"
    reports.mkdir()
    (reports / "TARGET_REDIRECT_SCOPE.json").write_text(json.dumps({
        "source_env_target_url": "https://old.example",
        "canonical_base_url": "https://moved.example",
        "allowed_redirect_hosts": ["moved.example"],
    }), encoding="utf-8")
    monkeypatch.setenv("ALISX_REPORTS_DIR", str(reports))
    monkeypatch.setenv("ALISX_TARGET_URL", "https://old.example")
    monkeypatch.setenv("ALISX_LAB_MAX_POWER", "true")

    assert "moved.example" in env_target_hosts()
    assert ScopeGate().check_url("https://moved.example/api/orders").allowed is True


def test_filter_keeps_moved_target_envelopes(monkeypatch):
    monkeypatch.setenv("ALISX_TARGET_URL", "https://old.example")
    monkeypatch.setenv("ALISX_TARGET_REDIRECT_HOSTS", "moved.example")
    envelopes = [
        {"url": "https://moved.example/api/orders", "method": "GET"},
        {"url": "https://evil.example/api/orders", "method": "GET"},
    ]

    kept = filter_envelopes_to_target(envelopes, "https://old.example")

    assert [x["url"] for x in kept] == ["https://moved.example/api/orders"]
