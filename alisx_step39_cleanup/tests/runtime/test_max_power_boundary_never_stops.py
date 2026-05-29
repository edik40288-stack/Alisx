from alisx.nexus.boundary_action_model import classify_boundary_action
from alisx.nexus.safe_confirmation_boundary import run_safe_confirmation_boundary


def test_max_power_boundary_action_model_does_not_hard_stop_final_door(monkeypatch):
    monkeypatch.setenv("ALISX_LAB_MAX_POWER", "true")
    cases = [
        ("POST", "http://127.0.0.1:8000/api/payouts", {"action": "confirm payout"}),
        ("POST", "http://127.0.0.1:8000/api/kyc/submit", {"approve": True}),
        ("DELETE", "http://127.0.0.1:8000/api/users/7", {"confirm": True}),
        ("GET", "http://127.0.0.1:8000/api/export?limit=1000", None),
    ]
    for method, url, payload in cases:
        decision = classify_boundary_action(url=url, method=method, payload=payload, reason="final-door lab check", expected="impact")
        assert decision.hard_stop is False
        assert decision.category == "max_power_execute_to_impact"
        assert decision.next_action_model == "execute_to_impact"


def test_safe_boundary_policy_is_execution_policy_in_max_power(monkeypatch, tmp_path):
    monkeypatch.setenv("ALISX_LAB_MAX_POWER", "true")
    reports = tmp_path / "reports"
    proofs = tmp_path / "proofs"
    reports.mkdir()
    # Minimal source row that safe boundary can turn into a task.
    (reports / "FOCUSED_HUNT_MODE.json").write_text(
        '{"rows":[{"endpoint":"POST http://127.0.0.1:8000/api/payouts","family":"payout","status":"suspect","impact":"money movement","owner_actual":"victim"}]}',
        encoding="utf-8",
    )
    result = run_safe_confirmation_boundary(reports, proofs, top=1, max_depth=2)
    assert result.boundary_policy["max_power_execute_to_impact"] is True
    assert result.boundary_policy["stop_before_money_movement"] is False
    assert result.boundary_policy["no_destructive_actions"] is False
    assert result.threads
    assert result.threads[0].boundary_status == "MAX_POWER_EXECUTION_READY"
    assert all(not t.stop_before for t in result.threads[0].tasks)
