from __future__ import annotations

import asyncio
import json
import os
from alisx.core.env_policy import env_target_url, lab_max_power_enabled
import re
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse, urljoin

from alisx.core.loader import load_dir
from alisx.core.models import RequestEnvelope, Role
from alisx.nexus.human_paced_guard import HumanPaceConfig, HumanPaceState, human_delay, paced_goto, inspect_page_health, maybe_enter_dry_run, register_action, settle, should_skip_route, write_human_pace_report

SAFE_NAV_KEYWORDS = (
    "profile", "settings", "security", "session", "sessions", "affiliate", "referral",
    "wallet", "account", "activity", "history", "transactions", "deposit", "overview",
    "dashboard", "api", "mfa", "notifications", "preferences", "kyc"
)
UNSAFE_TEXT = (
    "withdraw", "transfer", "delete", "remove", "submit", "confirm", "pay", "buy", "sell",
    "close account", "disable", "revoke", "logout", "sign out", "order", "trade"
)
STATIC = ("/_next/", ".js", ".css", "/cdn/", "/assets/", "/images/", "/fonts/", "/favicon", "/rum")


@dataclass
class BrowserAction:
    role: str
    action: str
    target: str
    verdict: str
    reason: str
    url_before: str = ""
    url_after: str = ""
    details: dict[str, Any] = field(default_factory=dict)


def _level() -> int:
    try:
        return max(0, min(6, int(os.getenv("ALISX_BROWSER_AGENT_LEVEL", os.getenv("ALISX_UI_AUTOMATION_LEVEL", "4")))))
    except Exception:
        return 4


def _max_actions() -> int:
    try:
        return max(1, min(200, int(os.getenv("ALISX_BROWSER_AGENT_MAX_ACTIONS", "40"))))
    except Exception:
        return 40


def _is_safe_url(url: str) -> bool:
    if lab_max_power_enabled():
        return True
    u = url.lower()
    if any(x in u for x in STATIC):
        return False
    return any(k in u for k in SAFE_NAV_KEYWORDS)


def _target_routes_from_env(limit: int = 40) -> list[str]:
    base = env_target_url().strip()
    if not base:
        return []
    if not base.startswith(("http://", "https://")):
        base = "http://" + base
    seeds = ["/", "/login", "/register", "/dashboard", "/profile", "/settings", "/account", "/security", "/wallet", "/transactions", "/graphql", "/api"]
    out: list[str] = []
    seen: set[str] = set()
    for path in seeds:
        u = urljoin(base.rstrip("/") + "/", path.lstrip("/"))
        if u not in seen and not any(x in u.lower() for x in UNSAFE_TEXT):
            out.append(u); seen.add(u)
        if len(out) >= limit:
            break
    return out


def _unique_routes(envs: list[RequestEnvelope], limit: int = 60) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for e in envs:
        if not e.url or not _is_safe_url(e.url):
            continue
        p = urlparse(e.url)
        route = f"{p.scheme}://{p.netloc}{p.path}"
        if route not in seen:
            out.append(route); seen.add(route)
        if len(out) >= limit:
            break
    if not out and os.getenv("ALISX_BROWSER_AGENT_ENV_FALLBACK", "true").strip().lower() in {"1", "true", "yes", "on"}:
        out = _target_routes_from_env(limit)
    return out


async def _inspect_page(page) -> dict[str, Any]:
    return await page.evaluate(
        """() => {
          const text = (el) => (el.innerText || el.textContent || el.value || el.getAttribute('aria-label') || el.getAttribute('title') || '').trim().slice(0,160);
          const visible = (el) => {
            const r = el.getBoundingClientRect(); const s = getComputedStyle(el);
            return r.width > 0 && r.height > 0 && s.visibility !== 'hidden' && s.display !== 'none';
          };
          const buttons = [...document.querySelectorAll('button, [role=button], a, input[type=button], input[type=submit]')]
            .filter(visible).slice(0,80).map((el,i)=>({i, tag:el.tagName, text:text(el), href:el.href || '', type:el.type || '', disabled:!!el.disabled}));
          const forms = [...document.querySelectorAll('form')].slice(0,20).map((f,i)=>({i, action:f.action || '', method:f.method || '', inputs:[...f.querySelectorAll('input,select,textarea')].slice(0,30).map(x=>({name:x.name||'', type:x.type||x.tagName, placeholder:x.placeholder||'', value:String(x.value||'').slice(0,80)}))}));
          const links = [...document.querySelectorAll('a[href]')].filter(visible).slice(0,120).map((a,i)=>({i, text:text(a), href:a.href}));
          return {url:location.href, title:document.title, buttons, forms, links};
        }"""
    )


def _safe_click_candidates(snapshot: dict[str, Any]) -> list[dict[str, Any]]:
    candidates: list[dict[str, Any]] = []
    for b in snapshot.get("buttons", []):
        label = (b.get("text") or b.get("href") or "").lower()
        if not label:
            continue
        if any(x in label for x in UNSAFE_TEXT):
            continue
        if any(k in label for k in SAFE_NAV_KEYWORDS):
            candidates.append(b)
    return candidates[:10]


def _write_report(actions: list[BrowserAction], reports_dir: Path) -> None:
    reports_dir.mkdir(parents=True, exist_ok=True)
    (reports_dir / "BROWSER_ACTION_AGENT.json").write_text(json.dumps([asdict(a) for a in actions], indent=2, ensure_ascii=False), encoding="utf-8")
    counts: dict[str, int] = {}
    for a in actions:
        counts[a.verdict] = counts.get(a.verdict, 0) + 1
    lines = ["# Browser Action Agent", "", "Safe UI exploration layer used to create fresh state and coverage for business-logic chains.", "", "## Summary"]
    for k, v in sorted(counts.items()): lines.append(f"- **{k}**: {v}")
    lines += ["", "## Actions"]
    for i, a in enumerate(actions, 1):
        lines += [f"### {i}. {a.verdict} — {a.action}", f"- role: `{a.role}`", f"- target: `{a.target}`", f"- reason: {a.reason}"]
        if a.url_before or a.url_after: lines.append(f"- url: `{a.url_before}` → `{a.url_after}`")
        lines.append("")
    (reports_dir / "BROWSER_ACTION_AGENT.md").write_text("\n".join(lines), encoding="utf-8")


async def _run_for_role(cdp: str, role: Role, routes: list[str], level: int, max_actions: int, cfg: HumanPaceConfig | None = None, pace_state: HumanPaceState | None = None) -> list[BrowserAction]:
    actions: list[BrowserAction] = []
    cfg = cfg or HumanPaceConfig.from_env()
    pace_state = pace_state or HumanPaceState(role=role.value)
    max_actions = min(max_actions, cfg.max_actions_per_role) if cfg.enabled else max_actions
    try:
        from playwright.async_api import async_playwright
        async with async_playwright() as p:
            browser = await p.chromium.connect_over_cdp(cdp)
            ctx = (browser.contexts or [None])[0]
            if ctx is None:
                await browser.close(); return [BrowserAction(role.value, "connect", cdp, "REPLAY_FAILED", "no browser context")]
            page = (ctx.pages or [None])[0] or await ctx.new_page()
            if level <= 1:
                for r in routes[:max_actions]: actions.append(BrowserAction(role.value, "plan_route", r, "PLANNED", "level<=1: plan only"))
                await browser.close(); return actions
            for route in routes:
                if len(actions) >= max_actions: break
                skip, why = should_skip_route(route, cfg, pace_state)
                if skip:
                    actions.append(BrowserAction(role.value, "skip_human_pace", route, "SKIPPED", why, page.url if page else "", page.url if page else ""))
                    continue
                before = page.url
                try:
                    if level >= 2:
                        await paced_goto(page, route, cfg, pace_state, wait_until="domcontentloaded", timeout=15000, reason="browser_agent navigation")
                        health = await inspect_page_health(page)
                        if health.should_stop and cfg.stop_on_blocked_page and not lab_max_power_enabled():
                            register_action(pace_state, route, blocked=True)
                            maybe_enter_dry_run(pace_state, cfg)
                            actions.append(BrowserAction(role.value, "navigate", route, "BLOCKED_OR_404_STOP", health.reason, before, page.url))
                            continue
                        register_action(pace_state, route)
                        actions.append(BrowserAction(role.value, "navigate", route, "DONE", "safe route from captured traffic", before, page.url))
                    if level >= 4:
                        snap = await _inspect_page(page)
                        actions.append(BrowserAction(role.value, "inspect_state", route, "DONE", "captured buttons/forms/links without submit", page.url, page.url, {"buttons": len(snap.get('buttons', [])), "forms": len(snap.get('forms', [])), "links": len(snap.get('links', []))}))
                    if level >= 3:
                        snap = await _inspect_page(page)
                        for b in _safe_click_candidates(snap)[:2]:
                            if len(actions) >= max_actions: break
                            selector = f"button:has-text({json.dumps(b.get('text') or '')})" if b.get('tag') == 'BUTTON' and b.get('text') else None
                            # We report candidate; actual click is intentionally conservative unless it is a link to safe route.
                            href = b.get("href") or ""
                            if href and _is_safe_url(href):
                                u0 = page.url
                                skip2, why2 = should_skip_route(href, cfg, pace_state)
                                if skip2:
                                    actions.append(BrowserAction(role.value, "skip_safe_link", href, "SKIPPED", why2, u0, page.url, b))
                                    continue
                                await paced_goto(page, href, cfg, pace_state, wait_until="domcontentloaded", timeout=15000, reason="safe link navigation")
                                health2 = await inspect_page_health(page)
                                register_action(pace_state, href, blocked=health2.should_stop)
                                if health2.should_stop and not lab_max_power_enabled():
                                    maybe_enter_dry_run(pace_state, cfg)
                                    actions.append(BrowserAction(role.value, "safe_link_click", href, "BLOCKED_OR_404_STOP", health2.reason, u0, page.url, b))
                                else:
                                    actions.append(BrowserAction(role.value, "safe_link_click", href, "DONE", "navigated safe link candidate", u0, page.url, b))
                            else:
                                actions.append(BrowserAction(role.value, "click_candidate", b.get('text') or b.get('href') or str(b.get('i')), "PLANNED", "safe-looking click candidate recorded; no submit/destructive click", page.url, page.url, b))
                except Exception as exc:
                    register_action(pace_state, route, error=True)
                    actions.append(BrowserAction(role.value, "route_error", route, "ERROR", f"{type(exc).__name__}: {exc}", before, page.url))
            await browser.close()
    except Exception as exc:
        actions.append(BrowserAction(role.value, "cdp_error", cdp, "ERROR", f"{type(exc).__name__}: {exc}"))
    return actions


def run_browser_action_agent(input_dir: str | Path = "data/input", reports_dir: str | Path = "data/reports", *, attacker_cdp: str | None = None, victim_cdp: str | None = None, level: int | None = None, max_actions: int | None = None) -> list[BrowserAction]:
    envs = [e for e in load_dir(input_dir) if e.role in {Role.ATTACKER, Role.VICTIM}]
    routes = _unique_routes(envs)
    level = _level() if level is None else level
    max_actions = _max_actions() if max_actions is None else max_actions
    actions: list[BrowserAction] = []
    async def main():
        res: list[BrowserAction] = []
        cfg = HumanPaceConfig.from_env()
        states = []
        if attacker_cdp:
            st = HumanPaceState(role="attacker"); states.append(st); res.extend(await _run_for_role(attacker_cdp, Role.ATTACKER, routes, level, max_actions, cfg, st))
        if victim_cdp:
            st = HumanPaceState(role="victim"); states.append(st); res.extend(await _run_for_role(victim_cdp, Role.VICTIM, routes, level, max_actions, cfg, st))
        write_human_pace_report(reports_dir, cfg, states)
        return res
    if level <= 0:
        actions = [BrowserAction("both", "disabled", "", "SKIPPED", "ALISX_BROWSER_AGENT_LEVEL=0")]
    else:
        actions = asyncio.run(main()) if (attacker_cdp or victim_cdp) else [BrowserAction("both", "no_cdp", "", "SKIPPED", "no CDP endpoints supplied")]
    _write_report(actions, Path(reports_dir))
    return actions
