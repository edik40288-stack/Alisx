from __future__ import annotations

import time

from alisx.core.env_policy import RuntimePolicy
from alisx.core.rate_control import HostRateLimiter


def test_lab_max_power_does_not_bypass_http_pacing(monkeypatch):
    monkeypatch.setenv("ALISX_LAB_MAX_POWER", "true")
    monkeypatch.setenv("ALISX_GLOBAL_THROTTLE", "true")
    monkeypatch.setenv("ALISX_TEST_ENABLE_PACING", "true")
    sleeps: list[float] = []
    monkeypatch.setattr(time, "sleep", lambda seconds: sleeps.append(seconds))

    limiter = HostRateLimiter(rps=0.5, jitter_ms=0)
    limiter.wait("http://127.0.0.1:8000/graphql", reason="first")
    limiter.wait("http://127.0.0.1:8000/graphql", reason="second")

    assert sleeps, "second same-host request must be paced even in max-power mode"
    assert sleeps[-1] >= 1.0


def test_lab_max_power_defaults_to_careful_human_pace(monkeypatch):
    monkeypatch.setenv("ALISX_LAB_MAX_POWER", "true")
    monkeypatch.delenv("ALISX_HUMAN_PACE_PROFILE", raising=False)
    monkeypatch.delenv("HUMAN_PACE_PROFILE", raising=False)

    policy = RuntimePolicy.from_env()

    assert policy.pressure_hunt is True
    assert policy.human_pace_enabled is True
    assert policy.human_pace_profile == "careful"
    assert policy.min_delay_ms >= 1800
    assert policy.settle_ms >= 2500

import asyncio

from alisx.nexus.human_paced_guard import HumanPaceConfig, HumanPaceState, human_turn_delay, paced_goto, paced_reload


def test_browser_turn_delay_enforces_gap_even_after_previous_action(monkeypatch):
    cfg = HumanPaceConfig(enabled=True, min_delay_ms=2000, max_delay_ms=2000, settle_ms=250)
    state = HumanPaceState(role="attacker")
    state.last_action_ts = 100.0

    sleeps: list[float] = []
    monkeypatch.setattr("alisx.nexus.human_paced_guard.time.time", lambda: 100.5)
    monkeypatch.setattr("alisx.nexus.human_paced_guard.random.randint", lambda lo, hi: lo)

    async def fake_sleep(seconds: float):
        sleeps.append(seconds)

    monkeypatch.setattr("alisx.nexus.human_paced_guard.asyncio.sleep", fake_sleep)

    asyncio.run(human_turn_delay(cfg, state, "next browser action"))

    assert sleeps[0] >= 1.49, "must wait until minimum browser action gap is reached"
    assert sleeps[1] >= 2.0, "must still apply human jitter delay after the gap"


class _FakePage:
    def __init__(self):
        self.url = "http://local/start"
        self.calls: list[tuple[str, str]] = []

    async def goto(self, url: str, **kwargs):
        self.calls.append(("goto", url))
        self.url = url
        return {"ok": True}

    async def reload(self, **kwargs):
        self.calls.append(("reload", self.url))
        return {"ok": True}

    async def wait_for_timeout(self, ms: int):
        self.calls.append(("wait", str(ms)))


def test_paced_goto_wraps_navigation_with_human_wait_and_settle(monkeypatch):
    cfg = HumanPaceConfig(enabled=True, min_delay_ms=1800, max_delay_ms=1800, settle_ms=2500)
    state = HumanPaceState(role="attacker")
    sleeps: list[float] = []
    monkeypatch.setattr("alisx.nexus.human_paced_guard.random.randint", lambda lo, hi: lo)

    async def fake_sleep(seconds: float):
        sleeps.append(seconds)

    monkeypatch.setattr("alisx.nexus.human_paced_guard.asyncio.sleep", fake_sleep)
    page = _FakePage()

    asyncio.run(paced_goto(page, "http://local/dashboard", cfg, state, mark_action=True))

    assert sleeps and sleeps[0] >= 1.8
    assert ("goto", "http://local/dashboard") in page.calls
    assert ("wait", "2500") in page.calls
    assert state.actions == 1


def test_paced_reload_wraps_reload_with_human_wait_and_settle(monkeypatch):
    cfg = HumanPaceConfig(enabled=True, min_delay_ms=1800, max_delay_ms=1800, settle_ms=2500)
    state = HumanPaceState(role="attacker")
    sleeps: list[float] = []
    monkeypatch.setattr("alisx.nexus.human_paced_guard.random.randint", lambda lo, hi: lo)

    async def fake_sleep(seconds: float):
        sleeps.append(seconds)

    monkeypatch.setattr("alisx.nexus.human_paced_guard.asyncio.sleep", fake_sleep)
    page = _FakePage()

    asyncio.run(paced_reload(page, cfg, state, mark_action=True))

    assert sleeps and sleeps[0] >= 1.8
    assert ("reload", "http://local/start") in page.calls
    assert ("wait", "2500") in page.calls
    assert state.actions == 1
