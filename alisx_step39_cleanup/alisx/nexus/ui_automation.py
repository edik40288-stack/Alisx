from __future__ import annotations

import asyncio
import json
import os
import re
import time
from dataclasses import dataclass, asdict, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse, urlunparse, parse_qsl, urlencode

from alisx.core.loader import load_dir
from alisx.core.models import RequestEnvelope
from alisx.core.targeting import is_target_url
from alisx.core.env_policy import lab_max_power_enabled
from alisx.nexus.human_paced_guard import HumanPaceConfig, HumanPaceState, human_delay, inspect_page_health, maybe_enter_dry_run, register_action, settle, should_skip_route, write_human_pace_report

NOISE = (
    "/_next/", ".js", ".css", "/cdn/", "/cdn-cgi/", "/assets/", "/fonts/", "favicon",
    "sentry.io", "posthog.com", "google-analytics.com", "cointelegraph", "countries", "currencies",
)
SAFE_ROUTE_HINTS = (
    "dashboard", "wallet", "transactions", "affiliate", "profile", "settings", "security", "session",
    "verification", "kyc", "deposit", "withdraw", "convert", "account", "activity", "pnl",
)
DANGEROUS_WORDS = (
    "withdraw", "delete", "remove", "transfer", "send", "submit", "confirm", "pay", "trade", "order",
    "sell", "buy", "close", "cancel", "disable", "enable", "password", "email", "phone", "mfa", "kyc",
    "verify", "verification", "upload", "create", "save", "update",
)
SAFE_CLICK_HINTS = (
    "tab", "menu", "nav", "accordion", "details", "show", "expand", "history", "overview", "activity",
    "settings", "security", "sessions", "affiliate", "profile", "wallet", "transactions", "deposit", "convert",
)
SAFE_FILL_HINTS = ("search", "filter", "query", "symbol", "instrument", "currency", "asset")
SUBMIT_HINTS = ("submit", "save", "confirm", "continue", "next", "verify", "withdraw", "deposit", "transfer", "send", "pay")
SENSITIVE_INPUT_HINTS = ("password", "email", "phone", "otp", "code", "mfa", "kyc", "name", "address", "iban", "bank", "amount")

@dataclass
class UIAutomationConfig:
    level: int = 0
    max_actions: int = 40
    max_routes: int = 18
    delay_ms: int = 2500
    allow_form_fill: bool = False
    allow_submit: bool = False
    stop_on_new_api: bool = False
    prefer_current_tab: bool = True
    no_refresh_loop: bool = True
    dangerous_blocklist: list[str] = field(default_factory=lambda: list(DANGEROUS_WORDS))

    @classmethod
    def from_env(cls) -> "UIAutomationConfig":
        def b(name: str, default: str = "false") -> bool:
            return os.getenv(name, default).strip().lower() in {"1", "true", "yes", "on"}
        def i(name: str, default: str) -> int:
            try:
                return int(os.getenv(name, default))
            except Exception:
                return int(default)
        block = [x.strip().lower() for x in os.getenv("ALISX_UI_AUTO_DANGEROUS_BLOCKLIST", "").split(",") if x.strip()]
        return cls(
            level=max(0, min(6, i("ALISX_UI_AUTOMATION_LEVEL", "0"))),
            max_actions=i("ALISX_UI_AUTO_MAX_ACTIONS", os.getenv("ALISX_UI_MAX_ACTIONS", "40")),
            max_routes=i("ALISX_UI_AUTO_MAX_ROUTES", "18"),
            delay_ms=i("ALISX_UI_AUTO_DELAY_MS", os.getenv("ALISX_HUMAN_PACE_SETTLE_MS", "2500")),
            allow_form_fill=b("ALISX_UI_AUTO_ALLOW_FORM_FILL", "false"),
            allow_submit=b("ALISX_UI_AUTO_ALLOW_SUBMIT", "false"),
            stop_on_new_api=b("ALISX_UI_AUTO_STOP_ON_NEW_API", "false"),
            prefer_current_tab=b("ALISX_UI_PREFER_CURRENT_TAB", "true"),
            no_refresh_loop=b("ALISX_UI_NO_REFRESH_LOOP", "true"),
            dangerous_blocklist=block or list(DANGEROUS_WORDS),
        )

@dataclass
class UIAction:
    role: str
    action: str
    target: str
    verdict: str
    reason: str = ""
    url_before: str = ""
    url_after: str = ""
    api_seen_delta: int = 0
    elapsed_ms: int = 0

@dataclass
class UIScenario:
    scenario_id: str
    title: str
    priority: int
    route: str
    why: list[str]
    safe_objective: str
    blocked_actions: list[str] = field(default_factory=list)


def _is_noise(url: str) -> bool:
    low = url.lower()
    return any(n in low for n in NOISE)


def _clean_route(url: str) -> str:
    p = urlparse(url)
    qs = [(k, v) for k, v in parse_qsl(p.query) if k in {"tab", "section", "page", "type"}]
    return urlunparse((p.scheme, p.netloc, p.path, "", urlencode(qs), ""))


def _score_route(url: str) -> tuple[int, list[str]]:
    low = url.lower()
    score = 0
    why: list[str] = []
    for hint in SAFE_ROUTE_HINTS:
        if hint in low:
            score += 10
            why.append(hint)
    if "/api/" not in low and is_target_url(url):
        score += 5
    if "settings" in low or "security" in low or "session" in low:
        score += 20
        why.append("account/security state surface")
    if "wallet" in low or "transaction" in low or "pnl" in low:
        score += 18
        why.append("money/state read surface")
    if "affiliate" in low or "referral" in low:
        score += 15
        why.append("business logic surface")
    if "deposit" in low or "withdraw" in low:
        score += 10
        why.append("financial flow page: navigation only, no submit")
    return score, sorted(set(why))


def build_ui_scenarios(input_dir: str | Path, *, max_routes: int = 18, reports_dir: str | Path = "data/reports") -> list[UIScenario]:
    envs = load_dir(input_dir)
    candidates: dict[str, tuple[int, list[str]]] = {}
    for e in envs:
        if _is_noise(e.url):
            continue
        p = urlparse(e.url)
        if not is_target_url(e.url):
            continue
        # UI routes are useful even when captured through RSC URLs.
        route = _clean_route(e.url)
        if "/api/" in route or "graphql" in route:
            continue
        score, why = _score_route(route)
        if score <= 0:
            continue
        old = candidates.get(route)
        if old is None or score > old[0]:
            candidates[route] = (score, why)
    # Crumb Expander can add small-account discovery routes. They are ranked high but
    # still executed with current-tab preference and no refresh loop.
    try:
        crumb = json.loads((Path(reports_dir) / "CRUMB_DISCOVERY_TASKS.json").read_text(encoding="utf-8"))
        for t in crumb.get("tasks", []) or []:
            route = _clean_route(t.get("target") or "")
            if route and is_target_url(route):
                candidates.setdefault(route, (75, ["crumb discovery", "small-account marker flow"]))
    except Exception:
        pass
    ranked = sorted(candidates.items(), key=lambda kv: kv[1][0], reverse=True)[:max_routes]
    out: list[UIScenario] = []
    for idx, (route, (score, why)) in enumerate(ranked, 1):
        blocked = []
        low = route.lower()
        if any(x in low for x in ("withdraw", "deposit", "payment", "kyc", "security")):
            blocked = ["no form submit", "no confirmation buttons", "no upload", "no money/identity changes"]
        out.append(UIScenario(
            scenario_id=f"UI-{idx:03d}",
            title=f"Explore {urlparse(route).path or '/'}",
            priority=score,
            route=route,
            why=why or ["captured route with app state"],
            safe_objective="Open page, let app issue its natural API requests, click only navigation/tabs/details, and produce fresh state for proof cases.",
            blocked_actions=blocked,
        ))
    return out


def _safe_text(text: str, cfg: UIAutomationConfig) -> bool:
    low = (text or "").strip().lower()
    if not low:
        return False
    if any(w in low for w in cfg.dangerous_blocklist):
        return False
    return any(h in low for h in SAFE_CLICK_HINTS)


def _safe_fill_candidate(attrs: dict[str, str]) -> bool:
    joined = " ".join((attrs.get(k, "") or "") for k in ("type", "name", "id", "placeholder", "aria-label", "role")).lower()
    if any(x in joined for x in SENSITIVE_INPUT_HINTS):
        return False
    return any(x in joined for x in SAFE_FILL_HINTS)


def _looks_like_submit(text: str, attrs: dict[str, str] | None = None) -> bool:
    joined = (text or "").lower() + " " + " ".join((attrs or {}).values()).lower()
    return any(x in joined for x in SUBMIT_HINTS)


async def _connect(cdp: str | None):
    if not cdp:
        return None, None, None
    from playwright.async_api import async_playwright
    pw = await async_playwright().start()
    browser = await pw.chromium.connect_over_cdp(cdp)
    if not browser.contexts:
        ctx = await browser.new_context()
    else:
        ctx = browser.contexts[0]
    page = ctx.pages[0] if ctx.pages else await ctx.new_page()
    return pw, browser, page


async def _api_counter(page) -> dict[str, int]:
    counter = {"count": 0}
    def on_request(req):
        u = req.url.lower()
        if ("/api/" in u or "graphql" in u) and not _is_noise(u):
            counter["count"] += 1
    page.on("request", on_request)
    return counter


async def _try_safe_form_fill(page, cfg: UIAutomationConfig, role: str, actions: list[UIAction], budget: list[int], pace_cfg: HumanPaceConfig | None = None, pace_state: HumanPaceState | None = None) -> None:
    """Level 5: fill only search/filter-style fields. Never submit forms.

    This creates harmless UI state (filters/searches) and may trigger read-only API calls,
    but avoids identity, money, password, MFA, KYC, address, and amount fields.
    """
    if cfg.level < 5 or budget[0] <= 0:
        return
    try:
        loc = page.locator("input, textarea, select")
        count = min(await loc.count(), 30)
    except Exception:
        return
    for i in range(count):
        if budget[0] <= 0:
            return
        item = loc.nth(i)
        attrs = {}
        for attr in ("type", "name", "id", "placeholder", "aria-label", "role"):
            try:
                attrs[attr] = await item.get_attribute(attr) or ""
            except Exception:
                attrs[attr] = ""
        if not _safe_fill_candidate(attrs):
            continue
        before = page.url
        t0 = time.time()
        try:
            fill_value = "BTC" if any(x in (" ".join(attrs.values()).lower()) for x in ("currency", "asset", "symbol", "instrument")) else "test"
            if pace_cfg: await human_delay(pace_cfg, "before safe filter fill")
            await item.fill(fill_value, timeout=1000)
            if pace_cfg: await settle(page, pace_cfg)
            else: await page.wait_for_timeout(cfg.delay_ms)
            verdict = "FILLED_SAFE_FILTER"
            reason = f"safe filter/search field attrs={attrs}"[:220]
        except Exception as ex:
            verdict = "FILL_FAILED"
            reason = str(ex)[:160]
        budget[0] -= 1
        actions.append(UIAction(role=role, action="safe_fill", target=json.dumps(attrs, ensure_ascii=False)[:160], verdict=verdict, reason=reason, url_before=before, url_after=page.url, elapsed_ms=int((time.time()-t0)*1000)))


async def _collect_submit_candidates(page, cfg: UIAutomationConfig, role: str, actions: list[UIAction]) -> None:
    """Level 6: identify risky submit/confirm controls for human approval.

    It does not click them. It records exact labels and surrounding context so the
    user can manually decide whether to test inside the authorized scope.
    """
    if cfg.level < 6:
        return
    for selector in ("button", "input[type=submit]", "[role=button]", "a"):
        try:
            loc = page.locator(selector)
            count = min(await loc.count(), 60)
        except Exception:
            continue
        for i in range(count):
            item = loc.nth(i)
            try:
                txt = (await item.inner_text(timeout=300)).strip()[:120]
            except Exception:
                txt = ""
            attrs = {}
            for attr in ("type", "name", "id", "aria-label", "href"):
                try:
                    attrs[attr] = await item.get_attribute(attr) or ""
                except Exception:
                    attrs[attr] = ""
            if not _looks_like_submit(txt, attrs):
                continue
            actions.append(UIAction(
                role=role, action="submit_candidate", target=(txt or json.dumps(attrs, ensure_ascii=False))[:180],
                verdict="NEEDS_HUMAN_CONFIRMATION",
                reason="Level 6 never clicks submit/confirm automatically; review manually in scope",
                url_before=page.url, url_after=page.url,
            ))


async def _try_click_safe(page, cfg: UIAutomationConfig, role: str, actions: list[UIAction], budget: list[int], pace_cfg: HumanPaceConfig | None = None, pace_state: HumanPaceState | None = None) -> None:
    if cfg.level < 3 or budget[0] <= 0:
        return
    locators = [
        page.get_by_role("tab"),
        page.get_by_role("button"),
        page.get_by_role("link"),
    ]
    for loc in locators:
        try:
            count = min(await loc.count(), 20)
        except Exception:
            continue
        for i in range(count):
            if budget[0] <= 0:
                return
            item = loc.nth(i)
            try:
                txt = (await item.inner_text(timeout=600)).strip()[:120]
            except Exception:
                try:
                    txt = (await item.get_attribute("aria-label") or "")[:120]
                except Exception:
                    txt = ""
            if not _safe_text(txt, cfg):
                continue
            before = page.url
            t0 = time.time()
            try:
                if pace_cfg and pace_state and pace_state.dry_run:
                    verdict = "PLANNED_HUMAN_PACE"
                    reason = "dry-run after blocked page; click recorded only"
                else:
                    if pace_cfg: await human_delay(pace_cfg, "before safe UI click")
                    await item.click(timeout=1200)
                    if pace_cfg: await settle(page, pace_cfg)
                    else: await page.wait_for_timeout(cfg.delay_ms)
                    health = await inspect_page_health(page) if pace_cfg else None
                    if health and health.should_stop and not lab_max_power_enabled():
                        if pace_state: register_action(pace_state, page.url, blocked=True); maybe_enter_dry_run(pace_state, pace_cfg)
                        verdict = "BLOCKED_OR_404_STOP"
                        reason = health.reason
                    else:
                        if pace_state: register_action(pace_state, page.url)
                        verdict = "CLICKED_SAFE"
                        reason = "safe navigation/tab/details label"
            except Exception as ex:
                verdict = "CLICK_FAILED"
                reason = str(ex)[:160]
            budget[0] -= 1
            actions.append(UIAction(role=role, action="click", target=txt or "<no text>", verdict=verdict, reason=reason, url_before=before, url_after=page.url, elapsed_ms=int((time.time()-t0)*1000)))




async def _navigate_current_tab_first(page, target: str, cfg: UIAutomationConfig, pace_cfg: HumanPaceConfig | None = None, pace_state: HumanPaceState | None = None) -> tuple[str, str]:
    """Prefer SPA/current-tab clicks over repeated hard navigations.

    It tries links/buttons pointing to the target path. If that cannot be done, it
    uses one controlled goto as a fallback. It never reloads in a loop.
    """
    if pace_cfg and pace_state:
        skip, why = should_skip_route(target, pace_cfg, pace_state)
        if skip:
            return "SKIPPED_HUMAN_PACE", why
    if not cfg.prefer_current_tab:
        if pace_cfg: await human_delay(pace_cfg, "before direct goto")
        await page.goto(target, wait_until="domcontentloaded", timeout=15000)
        if pace_cfg: await settle(page, pace_cfg)
        return "NAVIGATED", "direct goto; current-tab preference disabled"
    before = page.url
    try:
        cur = urlparse(before); dst = urlparse(target)
        same_origin = cur.scheme == dst.scheme and cur.netloc == dst.netloc
    except Exception:
        same_origin = False
    if same_origin:
        path = urlparse(target).path.rstrip("/") or "/"
        selectors = [f'a[href="{path}"]', f'a[href$="{path}"]', f'[data-href$="{path}"]']
        for sel in selectors:
            try:
                loc = page.locator(sel)
                if await loc.count():
                    if pace_cfg: await human_delay(pace_cfg, "before current-tab SPA click")
                    await loc.first.click(timeout=1200)
                    if pace_cfg: await settle(page, pace_cfg)
                    else: await page.wait_for_timeout(max(250, cfg.delay_ms))
                    return "CLICK_NAVIGATED", "current-tab SPA/link click"
            except Exception:
                continue
    if cfg.no_refresh_loop and _clean_route(before) == _clean_route(target):
        return "ALREADY_ON_ROUTE", "already on target route; no refresh loop"
    if pace_cfg and not pace_cfg.hard_goto_allowed:
        return "PLANNED_HUMAN_PACE", "hard goto disabled by human-paced guard"
    if pace_cfg: await human_delay(pace_cfg, "before fallback goto")
    await page.goto(target, wait_until="domcontentloaded", timeout=15000)
    if pace_cfg: await settle(page, pace_cfg)
    return "NAVIGATED", "single controlled goto fallback; no refresh loop"

async def _run_role(role: str, cdp: str | None, scenarios: list[UIScenario], cfg: UIAutomationConfig, actions: list[UIAction], pace_cfg: HumanPaceConfig | None = None, pace_state: HumanPaceState | None = None) -> None:
    pw = browser = page = None
    try:
        pw, browser, page = await _connect(cdp)
        if page is None:
            actions.append(UIAction(role=role, action="connect", target=str(cdp), verdict="SKIPPED", reason="no cdp endpoint"))
            return
        api = await _api_counter(page)
        pace_cfg = pace_cfg or HumanPaceConfig.from_env()
        pace_state = pace_state or HumanPaceState(role=role)
        budget = [min(cfg.max_actions, pace_cfg.max_actions_per_role) if pace_cfg.enabled else cfg.max_actions]
        for sc in scenarios:
            if budget[0] <= 0:
                break
            if cfg.level < 2:
                actions.append(UIAction(role=role, action="plan", target=sc.route, verdict="PLANNED", reason="level<2 map-only"))
                continue
            before_api = api["count"]
            before = page.url
            t0 = time.time()
            try:
                verdict, nav_reason = await _navigate_current_tab_first(page, sc.route, cfg, pace_cfg, pace_state)
                if pace_cfg: await settle(page, pace_cfg)
                else: await page.wait_for_timeout(max(250, cfg.delay_ms))
                health = await inspect_page_health(page) if pace_cfg else None
                if health and health.should_stop and not lab_max_power_enabled():
                    verdict = "BLOCKED_OR_404_STOP"
                    nav_reason = health.reason
                    register_action(pace_state, sc.route, blocked=True)
                    maybe_enter_dry_run(pace_state, pace_cfg)
                elif not verdict.startswith("SKIPPED") and not verdict.startswith("PLANNED"):
                    register_action(pace_state, sc.route)
                reason = ("; ".join(sc.why[:4]) + "; " + nav_reason).strip("; ")
            except Exception as ex:
                verdict = "NAV_FAILED"
                reason = str(ex)[:200]
            budget[0] -= 1
            actions.append(UIAction(role=role, action="goto", target=sc.route, verdict=verdict, reason=reason, url_before=before, url_after=page.url if page else "", api_seen_delta=max(0, api["count"]-before_api), elapsed_ms=int((time.time()-t0)*1000)))
            if cfg.stop_on_new_api and api["count"] > before_api:
                continue
            await _try_click_safe(page, cfg, role, actions, budget, pace_cfg, pace_state)
            # Level 4 stays controlled: it can inspect forms, but never submits unless explicitly env-enabled.
            if cfg.level >= 4:
                try:
                    forms = await page.locator("form").count()
                    inputs = await page.locator("input, textarea, select").count()
                    actions.append(UIAction(role=role, action="inspect_forms", target=sc.route, verdict="OBSERVED", reason=f"forms={forms} inputs={inputs}; level={cfg.level}; submit_allowed=false_by_design"))
                except Exception:
                    pass
            await _try_safe_form_fill(page, cfg, role, actions, budget, pace_cfg, pace_state)
            await _collect_submit_candidates(page, cfg, role, actions)
    finally:
        try:
            if browser:
                await browser.close()
        except Exception:
            pass
        try:
            if pw:
                await pw.stop()
        except Exception:
            pass


def _write_reports(reports_dir: Path, cfg: UIAutomationConfig, scenarios: list[UIScenario], actions: list[UIAction]) -> None:
    reports_dir.mkdir(parents=True, exist_ok=True)
    data = {"config": asdict(cfg), "scenarios": [asdict(s) for s in scenarios], "actions": [asdict(a) for a in actions]}
    (reports_dir / "UI_AUTOMATION_REPORT.json").write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    lines: list[str] = []
    lines.append("# ALIS X — UI Automation Report")
    lines.append("")
    lines.append(f"level: **{cfg.level}**  max_actions: **{cfg.max_actions}**  allow_submit: **{cfg.allow_submit}**")
    lines.append("")
    lines.append("## Safety model")
    lines.append("This runner opens captured app routes in already-authenticated Chrome sessions. It prefers current-tab SPA/link clicks before a single controlled goto fallback, and it never refreshes in a loop. Levels 2-4 navigate/click/inspect. Level 5 may fill only harmless search/filter fields. Level 6 collects submit/confirm candidates for manual approval, but never clicks them. Destructive submits, financial actions, KYC uploads, password/email/MFA changes remain blocked by design.")
    lines.append("")
    lines.append("## Generated scenarios")
    for s in scenarios:
        lines.append(f"### {s.scenario_id} — {s.title}")
        lines.append(f"- priority: **{s.priority}**")
        lines.append(f"- route: `{s.route}`")
        lines.append(f"- why: {', '.join(s.why)}")
        lines.append(f"- objective: {s.safe_objective}")
        if s.blocked_actions:
            lines.append(f"- blocked: {', '.join(s.blocked_actions)}")
        lines.append("")
    lines.append("## Actions performed")
    for a in actions:
        lines.append(f"- **{a.role}** `{a.action}` `{a.target}` → **{a.verdict}**; api_delta={a.api_seen_delta}; {a.reason}")
    lines.append("")
    lines.append("## Next proof step")
    lines.append("Run `precision` or `guided` after UI automation. New API calls created by navigation should become fresh proof cases with live state.")
    (reports_dir / "UI_AUTOMATION_REPORT.md").write_text("\n".join(lines), encoding="utf-8")


def run_ui_automation(input_dir: str | Path, reports_dir: str | Path = "data/reports", *, attacker_cdp: str | None = None, victim_cdp: str | None = None, level: int | None = None, max_actions: int | None = None) -> list[UIAction]:
    cfg = UIAutomationConfig.from_env()
    if level is not None:
        cfg.level = max(0, min(6, level))
    if max_actions is not None:
        cfg.max_actions = max_actions
    scenarios = build_ui_scenarios(input_dir, max_routes=cfg.max_routes, reports_dir=reports_dir)
    actions: list[UIAction] = []
    if cfg.level <= 0:
        actions.append(UIAction(role="system", action="ui_automation", target="env", verdict="DISABLED", reason="ALISX_UI_AUTOMATION_LEVEL=0"))
        _write_reports(Path(reports_dir), cfg, scenarios, actions)
        return actions
    async def runner():
        pace_cfg = HumanPaceConfig.from_env()
        states = []
        st_a = HumanPaceState(role="attacker"); states.append(st_a); await _run_role("attacker", attacker_cdp, scenarios, cfg, actions, pace_cfg, st_a)
        st_v = HumanPaceState(role="victim"); states.append(st_v); await _run_role("victim", victim_cdp, scenarios, cfg, actions, pace_cfg, st_v)
        write_human_pace_report(reports_dir, pace_cfg, states)
    asyncio.run(runner())
    _write_reports(Path(reports_dir), cfg, scenarios, actions)
    return actions
