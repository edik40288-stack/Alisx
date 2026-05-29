from __future__ import annotations

"""Human-paced browser guard for ALIS X.

This is not another brain. It is a safety governor for the browser hands:
- slow down navigation/click loops;
- stop after repeated 404/blocked pages;
- avoid probing unknown synthetic routes too aggressively;
- prefer observation and current-tab navigation over rapid route churn.
"""

import asyncio
import json
import os
import random
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse, urlunparse, parse_qsl, urlencode
from alisx.nexus.env_policy import runtime_policy, lab_max_power_enabled

TRUTHY = {"1", "true", "yes", "on"}

def _env_on(name: str, default: str = "false") -> bool:
    candidates = [name]
    if name.startswith("ALISX_"):
        candidates.append(name[6:])
    else:
        candidates.append("ALISX_" + name)
    for key in candidates:
        if key in os.environ:
            return os.getenv(key, default).strip().lower() in TRUTHY
    return str(default).strip().lower() in TRUTHY

def _env_value(name: str, default: str = "") -> str:
    candidates = [name]
    if name.startswith("ALISX_"):
        candidates.append(name[6:])
    else:
        candidates.append("ALISX_" + name)
    for key in candidates:
        if key in os.environ:
            return os.getenv(key, default)
    return default
BLOCKED_TITLE_MARKERS = ("404", "not found", "access denied", "forbidden", "blocked", "too many", "rate limit")
BLOCKED_BODY_MARKERS = (
    "this page could not be found",
    "404",
    "not found",
    "access denied",
    "forbidden",
    "too many requests",
    "rate limit",
    "temporarily blocked",
    "unusual traffic",
)
NOISE_PATHS = ("/_next/", "/static/", ".js", ".css", "/fonts/", "/images/", "/assets/", "favicon", "/rum")
HIGH_VALUE_HINTS = ("wallet", "account", "session", "security", "kyc", "verification", "transaction", "deposit", "withdraw", "affiliate", "profile", "settings", "activity", "graphql")
DANGEROUS_CLICK_WORDS = (
    "withdraw", "transfer", "delete", "remove", "submit", "confirm", "pay", "buy", "sell", "trade", "order",
    "disable", "revoke", "logout", "sign out", "close", "verify", "upload", "save", "update", "continue", "next",
)

@dataclass
class HumanPaceConfig:
    enabled: bool = True
    profile: str = "careful"
    min_delay_ms: int = 1800
    max_delay_ms: int = 5200
    settle_ms: int = 2500
    max_actions_per_role: int = 18
    max_route_errors_per_role: int = 3
    max_404_per_role: int = 2
    max_same_family_actions: int = 4
    hard_goto_allowed: bool = True
    prefer_observation: bool = True
    no_synthetic_probe_routes: bool = True
    stop_on_blocked_page: bool = True
    dry_run_after_block: bool = True

    @classmethod
    def from_env(cls) -> "HumanPaceConfig":
        def b(name: str, default: str) -> bool:
            return _env_on(name, default)
        def i(name: str, default: str) -> int:
            try:
                return int(_env_value(name, default))
            except Exception:
                return int(default)
        policy = runtime_policy()
        return cls(
            enabled=policy.human_pace_enabled,
            profile=policy.human_pace_profile,
            min_delay_ms=policy.min_delay_ms,
            max_delay_ms=policy.max_delay_ms,
            settle_ms=policy.settle_ms,
            max_actions_per_role=policy.max_actions_per_role,
            max_route_errors_per_role=policy.max_route_errors_per_role,
            max_404_per_role=policy.max_404_per_role,
            max_same_family_actions=policy.max_same_family_actions,
            hard_goto_allowed=b("ALISX_HUMAN_PACE_HARD_GOTO", "true"),
            prefer_observation=b("ALISX_HUMAN_PACE_PREFER_OBSERVATION", "true"),
            no_synthetic_probe_routes=b("ALISX_HUMAN_PACE_NO_SYNTHETIC_PROBES", "true"),
            stop_on_blocked_page=b("ALISX_HUMAN_PACE_STOP_ON_BLOCKED_PAGE", "false" if policy.pressure_hunt else "true"),
            dry_run_after_block=b("ALISX_HUMAN_PACE_DRY_RUN_AFTER_BLOCK", "true"),
        )

@dataclass
class HumanPaceState:
    role: str
    actions: int = 0
    route_errors: int = 0
    blocked_pages: int = 0
    last_action_ts: float = 0.0
    family_counts: dict[str, int] = field(default_factory=dict)
    dry_run: bool = False
    notes: list[str] = field(default_factory=list)

    def family_count(self, family: str) -> int:
        return self.family_counts.get(family, 0)

    def mark_family(self, family: str) -> None:
        self.family_counts[family] = self.family_counts.get(family, 0) + 1

@dataclass
class PageHealth:
    url: str = ""
    title: str = ""
    status: str = "UNKNOWN"
    reason: str = ""
    should_stop: bool = False


def clean_route(url: str) -> str:
    try:
        p = urlparse(url)
        qs = [(k, v) for k, v in parse_qsl(p.query) if k in {"tab", "section", "page", "type"}]
        return urlunparse((p.scheme, p.netloc, p.path.rstrip("/") or "/", "", urlencode(qs), ""))
    except Exception:
        return url


def route_family(url: str) -> str:
    low = url.lower()
    for h in HIGH_VALUE_HINTS:
        if h in low:
            return h
    try:
        p = urlparse(url)
        parts = [x for x in p.path.split("/") if x]
        return parts[0] if parts else "root"
    except Exception:
        return "unknown"


def is_synthetic_probe(url: str) -> bool:
    low = url.lower()
    return "__alis_probe" in low or "alis_probe" in low


def is_static_noise(url: str) -> bool:
    low = url.lower()
    return any(n in low for n in NOISE_PATHS)


def should_skip_route(url: str, cfg: HumanPaceConfig, state: HumanPaceState) -> tuple[bool, str]:
    # LAB_MAX_POWER permits stronger proof checks, but it must not make the
    # browser behave like a bot. Static/noise suppression and pacing still apply.
    if not cfg.enabled:
        return False, "human pace disabled"
    max_power = lab_max_power_enabled()
    if state.dry_run:
        return True, "dry-run after blocked page; observe only"
    if state.actions >= cfg.max_actions_per_role:
        return True, f"role action budget reached: {state.actions}/{cfg.max_actions_per_role}"
    if is_static_noise(url):
        return True, "static/noise route"
    if cfg.no_synthetic_probe_routes and is_synthetic_probe(url):
        return True, "synthetic probe route suppressed for UI pacing"
    fam = route_family(url)
    if state.family_count(fam) >= cfg.max_same_family_actions:
        return True, f"same-family budget reached: {fam}"
    if state.route_errors >= cfg.max_route_errors_per_role:
        return True, "too many route errors; stop UI pressure"
    if state.blocked_pages >= cfg.max_404_per_role:
        return True, "too many 404/blocked pages; stop UI pressure"
    return False, "ok"


async def human_delay(cfg: HumanPaceConfig, reason: str = "") -> None:
    if not cfg.enabled:
        return
    lo = max(0, min(cfg.min_delay_ms, cfg.max_delay_ms))
    hi = max(lo, cfg.max_delay_ms)
    delay = random.randint(lo, hi) / 1000.0
    await asyncio.sleep(delay)


async def human_turn_delay(cfg: HumanPaceConfig, state: HumanPaceState | None = None, reason: str = "") -> None:
    """Wait before a browser-visible action.

    This is deliberately applied even in LAB_MAX_POWER: max-power may increase
    what is allowed to test, but it must not make the browser fire actions in a
    machine-gun pattern. If a state object is provided we also enforce a minimum
    gap from the previous action.
    """
    if not cfg.enabled:
        return
    now = time.time()
    if state and state.last_action_ts:
        min_gap = max(0, cfg.min_delay_ms) / 1000.0
        elapsed = now - state.last_action_ts
        if elapsed < min_gap:
            await asyncio.sleep(min_gap - elapsed)
    await human_delay(cfg, reason)


async def paced_goto(page: Any, url: str, cfg: HumanPaceConfig, state: HumanPaceState | None = None, *,
                     wait_until: str = "domcontentloaded", timeout: int = 15000, reason: str = "navigation",
                     mark_action: bool = False) -> Any:
    await human_turn_delay(cfg, state, reason)
    result = await page.goto(url, wait_until=wait_until, timeout=timeout)
    await settle(page, cfg)
    if mark_action and state is not None:
        register_action(state, url)
    return result


async def paced_reload(page: Any, cfg: HumanPaceConfig, state: HumanPaceState | None = None, *,
                       wait_until: str = "domcontentloaded", timeout: int = 15000, reason: str = "reload",
                       mark_action: bool = False) -> Any:
    await human_turn_delay(cfg, state, reason)
    result = await page.reload(wait_until=wait_until, timeout=timeout)
    await settle(page, cfg)
    if mark_action and state is not None:
        register_action(state, getattr(page, "url", "") or "reload")
    return result


async def paced_click(locator_or_page: Any, cfg: HumanPaceConfig, state: HumanPaceState | None = None, *,
                      target: str = "", reason: str = "click", **kwargs: Any) -> Any:
    await human_turn_delay(cfg, state, reason)
    result = await locator_or_page.click(**kwargs)
    await asyncio.sleep(random.randint(450, 1400) / 1000.0)
    if state is not None:
        register_action(state, target or getattr(locator_or_page, "url", "") or "click")
    return result


async def settle(page: Any, cfg: HumanPaceConfig) -> None:
    if not cfg.enabled:
        return
    try:
        await page.wait_for_timeout(max(250, cfg.settle_ms))
    except Exception:
        await asyncio.sleep(max(0.25, cfg.settle_ms / 1000.0))


async def inspect_page_health(page: Any) -> PageHealth:
    try:
        data = await page.evaluate("""() => {
          const body = (document.body && document.body.innerText || '').slice(0, 2000).toLowerCase();
          return {url: location.href, title: document.title || '', body};
        }""")
        url = str(data.get("url") or "")
        title = str(data.get("title") or "")
        body = str(data.get("body") or "")
        tl = title.lower()
        if any(m in tl for m in BLOCKED_TITLE_MARKERS) or any(m in body for m in BLOCKED_BODY_MARKERS):
            if lab_max_power_enabled():
                return PageHealth(url=url, title=title, status="BLOCKED_OR_404_MAX_POWER_CONTINUE", reason="blocked/404 marker observed, MAX_POWER continues", should_stop=False)
            return PageHealth(url=url, title=title, status="BLOCKED_OR_404", reason="blocked/404 marker in title/body", should_stop=True)
        return PageHealth(url=url, title=title, status="OK", reason="page looks usable", should_stop=False)
    except Exception as exc:
        return PageHealth(status="UNKNOWN", reason=f"inspect_failed:{type(exc).__name__}")


def register_action(state: HumanPaceState, url: str, *, error: bool = False, blocked: bool = False) -> None:
    state.actions += 1
    state.last_action_ts = time.time()
    if error:
        state.route_errors += 1
    if blocked:
        state.blocked_pages += 1
        if state.blocked_pages >= 1:
            state.notes.append("blocked/404 page observed; browser hands should slow down")
    state.mark_family(route_family(url))


def maybe_enter_dry_run(state: HumanPaceState, cfg: HumanPaceConfig) -> None:
    if cfg.enabled and cfg.dry_run_after_block and state.blocked_pages > 0:
        state.dry_run = True
        state.notes.append("entered dry-run/observe-only mode after blocked page")


def write_human_pace_report(reports_dir: str | Path, cfg: HumanPaceConfig, states: list[HumanPaceState] | None = None) -> None:
    rd = Path(reports_dir); rd.mkdir(parents=True, exist_ok=True)
    data = {"config": asdict(cfg), "states": [asdict(s) for s in (states or [])]}
    (rd / "HUMAN_PACED_GUARD.json").write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    lines = ["# ALIS X — Human-Paced Browser Guard", "", "Browser hands governor: slower, observable, less block-prone UI exploration.", "", "## Config"]
    for k, v in asdict(cfg).items():
        lines.append(f"- `{k}`: `{v}`")
    if states:
        lines += ["", "## Runtime states"]
        for s in states:
            lines += [f"### {s.role}", f"- actions: **{s.actions}**", f"- route_errors: **{s.route_errors}**", f"- blocked_pages: **{s.blocked_pages}**", f"- dry_run: **{s.dry_run}**", f"- family_counts: `{s.family_counts}`"]
            if s.notes: lines.append(f"- notes: {'; '.join(s.notes)}")
    (rd / "HUMAN_PACED_GUARD.md").write_text("\n".join(lines), encoding="utf-8")


def run_human_paced_guard(reports_dir: str | Path = "data/reports") -> dict[str, Any]:
    cfg = HumanPaceConfig.from_env()
    write_human_pace_report(reports_dir, cfg, [])
    return {"enabled": cfg.enabled, "profile": cfg.profile, "min_delay_ms": cfg.min_delay_ms, "max_delay_ms": cfg.max_delay_ms, "max_actions_per_role": cfg.max_actions_per_role}
