from __future__ import annotations

from alisx.core.env_policy import RuntimePolicy
from alisx.nexus.human_paced_guard import HumanPaceConfig, HumanPaceState, should_skip_route, maybe_enter_dry_run


def test_runtime_policy_defaults_to_human_paced_normal(monkeypatch):
    for key in ["ALISX_LAB_MAX_POWER", "ALISX_PRESSURE_HUNT", "PRESSURE_HUNT", "ALISX_HARD_BOUNDARY_ONLY", "HARD_BOUNDARY_ONLY", "ALISX_HUMAN_PACE_PROFILE"]:
        monkeypatch.delenv(key, raising=False)
    p = RuntimePolicy.from_env()
    assert p.pressure_hunt is False
    assert p.human_pace_enabled is True
    assert p.human_pace_profile == "normal"
    assert p.min_delay_ms >= 900


def test_lab_max_power_still_uses_human_pace(monkeypatch):
    monkeypatch.setenv("ALISX_LAB_MAX_POWER", "1")
    monkeypatch.delenv("ALISX_HUMAN_PACE", raising=False)
    p = RuntimePolicy.from_env()
    assert p.pressure_hunt is True
    assert p.human_pace_enabled is True


def test_human_pace_suppresses_static_even_in_lab(monkeypatch):
    monkeypatch.setenv("ALISX_LAB_MAX_POWER", "1")
    cfg = HumanPaceConfig.from_env()
    skip, why = should_skip_route("https://target/static/app.js", cfg, HumanPaceState("attacker"))
    assert skip is True
    assert "static" in why


def test_dry_run_after_block_applies_in_lab(monkeypatch):
    monkeypatch.setenv("ALISX_LAB_MAX_POWER", "1")
    cfg = HumanPaceConfig.from_env()
    state = HumanPaceState("attacker", blocked_pages=1)
    maybe_enter_dry_run(state, cfg)
    assert state.dry_run is True


def test_lab_max_power_lifts_soft_policy_but_keeps_human_limits(monkeypatch):
    monkeypatch.setenv("ALISX_LAB_MAX_POWER", "1")
    monkeypatch.delenv("ALISX_HUMAN_PACE_PROFILE", raising=False)
    p = RuntimePolicy.from_env()
    assert p.safe_read_only_first is False
    assert p.allow_page_reload is True
    assert p.guarded_execution is True
    assert p.human_pace_enabled is True
    assert p.min_delay_ms >= 1800
    assert p.max_delay_ms >= p.min_delay_ms


def test_lab_max_power_does_not_bypass_human_action_budgets(monkeypatch):
    monkeypatch.setenv("ALISX_LAB_MAX_POWER", "1")
    cfg = HumanPaceConfig.from_env()
    state = HumanPaceState("attacker", actions=cfg.max_actions_per_role)
    skip, why = should_skip_route("https://target.local/profile", cfg, state)
    assert skip is True
    assert "role action budget" in why


def test_lab_max_power_does_not_bypass_same_family_budget(monkeypatch):
    monkeypatch.setenv("ALISX_LAB_MAX_POWER", "1")
    cfg = HumanPaceConfig.from_env()
    state = HumanPaceState("attacker")
    family = "profile"
    state.family_counts[family] = cfg.max_same_family_actions
    skip, why = should_skip_route("https://target.local/profile/settings", cfg, state)
    assert skip is True
    assert "same-family budget" in why


def test_lab_max_power_still_suppresses_synthetic_ui_probe_routes(monkeypatch):
    monkeypatch.setenv("ALISX_LAB_MAX_POWER", "1")
    cfg = HumanPaceConfig.from_env()
    skip, why = should_skip_route("https://target.local/__alis_probe/check", cfg, HumanPaceState("attacker"))
    assert skip is True
    assert "synthetic probe" in why
