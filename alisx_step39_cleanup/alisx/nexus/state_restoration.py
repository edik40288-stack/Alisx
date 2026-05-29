from __future__ import annotations

import asyncio
import json
import os
import re
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from alisx.core.loader import load_dir
from alisx.core.models import Role
from alisx.core.env_policy import env_target_url
from alisx.nexus.human_paced_guard import HumanPaceConfig, HumanPaceState, paced_goto

HIGH_VALUE = ("dashboard","settings","profile","security","session","wallet","account","activity","transactions","affiliate","referral","kyc","deposit","withdraw","api","developer","billing","organization","team")
TOKEN_RE = re.compile(r"eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}")

@dataclass
class StateSnapshot:
    role: str
    ready: bool
    current_url: str = ""
    cookies: int = 0
    local_storage_keys: list[str] = field(default_factory=list)
    session_storage_keys: list[str] = field(default_factory=list)
    has_runtime_token: bool = False
    likely_logged_in: bool = False
    routes_restored: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


def _truthy(name: str, default: str = "true") -> bool:
    return os.getenv(name, default).strip().lower() in {"1","true","yes","on"}


def _int_env(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, str(default)))
    except Exception:
        return default


async def _bounded(awaitable, timeout_sec: int, fallback=None):
    """Run a Playwright/CDP operation with a hard timeout.

    State restoration is a best-effort pre-flight stage; it must never block the
    whole full-auto organism. If a browser/page hangs, we return fallback and let
    the later deterministic verifier continue.
    """
    try:
        return await asyncio.wait_for(awaitable, timeout=max(1, timeout_sec))
    except asyncio.TimeoutError:
        return fallback


def _target_url() -> str:
    t = env_target_url()
    return (t if t.startswith("http") else "https://" + t) if t else ""


def _route_score(url: str) -> int:
    low = url.lower()
    score = 0
    if any(x in low for x in HIGH_VALUE): score += 40
    if "graphql" in low or "api" in low: score += 15
    if any(x in low for x in ("/_next/", ".js", ".css", "/cdn/", "/rum")): score -= 100
    return score


def _candidate_routes(input_dir: str | Path, limit: int = 12) -> list[str]:
    routes: dict[str, int] = {}
    target = _target_url()
    target_host = urlparse(target).netloc.lower()
    for e in load_dir(input_dir):
        try:
            p = urlparse(e.url)
            if p.scheme not in {"http", "https"}: continue
            host = p.netloc.lower()
            # Prefer frontend routes; API URLs are replayed by request, not navigated.
            if target_host and target_host not in host and not host.endswith(target_host):
                continue
            if any(x in p.path.lower() for x in ("/_next/", "/cdn/", "/api/", "/graphql")):
                continue
            route = f"{p.scheme}://{p.netloc}{p.path}"
            routes[route] = max(routes.get(route, 0), _route_score(route))
        except Exception:
            pass
    if target:
        routes.setdefault(target, 10)
    return [u for u, _ in sorted(routes.items(), key=lambda kv: kv[1], reverse=True)[:limit]]

async def _dump_storage(page: Any) -> dict[str, Any]:
    try:
        return await page.evaluate("""() => {
          const dump = (s) => { const o = {}; for (let i=0;i<s.length;i++){ const k=s.key(i); o[k]=s.getItem(k); } return o; };
          return {localStorage: dump(localStorage), sessionStorage: dump(sessionStorage), title: document.title, bodyText: document.body ? document.body.innerText.slice(0,2000) : ''};
        }""")
    except Exception:
        return {"localStorage": {}, "sessionStorage": {}, "bodyText": ""}

async def _restore_role(cdp: str, role: Role, routes: list[str], max_routes: int) -> StateSnapshot:
    snap = StateSnapshot(role=role.value, ready=False)
    connect_timeout = _int_env("ALISX_STATE_RESTORE_CONNECT_TIMEOUT_SEC", 25)
    op_timeout = _int_env("ALISX_STATE_RESTORE_OPERATION_TIMEOUT_SEC", 10)
    nav_timeout_ms = _int_env("ALISX_STATE_RESTORE_TIMEOUT_MS", 12000)
    delay = _int_env("ALISX_STATE_RESTORE_DELAY_MS", 650)
    pace_cfg = HumanPaceConfig.from_env()
    pace_state = HumanPaceState(role=role.value)
    browser = None
    try:
        from playwright.async_api import async_playwright
        async with async_playwright() as pw:
            browser = await _bounded(pw.chromium.connect_over_cdp(cdp), connect_timeout)
            if browser is None:
                snap.errors.append(f"connect_timeout>{connect_timeout}s")
                return snap

            ctx = browser.contexts[0] if browser.contexts else await _bounded(browser.new_context(), op_timeout)
            if ctx is None:
                snap.errors.append(f"context_timeout>{op_timeout}s")
                return snap

            pages = [p for p in ctx.pages if not p.is_closed()]
            page = pages[0] if pages else await _bounded(ctx.new_page(), op_timeout)
            if page is None:
                snap.errors.append(f"page_timeout>{op_timeout}s")
                return snap

            cookies = await _bounded(ctx.cookies(), op_timeout, fallback=[])
            snap.cookies = len(cookies or [])
            snap.current_url = getattr(page, "url", "") or ""
            storage = await _bounded(_dump_storage(page), op_timeout, fallback={"localStorage": {}, "sessionStorage": {}, "bodyText": ""})
            ls = storage.get("localStorage", {}) or {}
            ss = storage.get("sessionStorage", {}) or {}
            snap.local_storage_keys = sorted(list(ls.keys()))[:50]
            snap.session_storage_keys = sorted(list(ss.keys()))[:50]
            blob = json.dumps(storage, ensure_ascii=False, default=str) + json.dumps(cookies or [], ensure_ascii=False, default=str)
            snap.has_runtime_token = bool(TOKEN_RE.search(blob)) or any("token" in k.lower() or "auth" in k.lower() for k in list(ls.keys()) + list(ss.keys()))
            login_words = (storage.get("bodyText") or "").lower()
            snap.likely_logged_in = snap.has_runtime_token or any(w in login_words for w in ("logout", "sign out", "wallet", "dashboard", "account", "profile"))

            # Navigation is disabled by default. When enabled, it is strictly bounded
            # by max_routes + per-route timeout; no reloads and no retry loop here.
            if _truthy("ALISX_STATE_RESTORE_NAVIGATE", "false"):
                for route in routes[:max_routes]:
                    try:
                        nav = await _bounded(
                            paced_goto(page, route, pace_cfg, pace_state, wait_until="domcontentloaded", timeout=nav_timeout_ms, reason="state restoration navigation"),
                            max(2, int(nav_timeout_ms / 1000) + 3 + int(pace_cfg.max_delay_ms / 1000)),
                            fallback=None,
                        )
                        if nav is None:
                            snap.errors.append(f"route_timeout {route}")
                            continue
                        await _bounded(page.wait_for_timeout(delay), max(1, int(delay / 1000) + 2), fallback=None)
                        snap.routes_restored.append(route)
                    except Exception as exc:
                        snap.errors.append(f"route {route}: {type(exc).__name__}: {str(exc)[:180]}")
            snap.current_url = getattr(page, "url", "") or snap.current_url
            snap.ready = snap.likely_logged_in or snap.cookies > 0
    except Exception as exc:
        snap.errors.append(f"{type(exc).__name__}: {str(exc)[:300]}")
    finally:
        # Do not let browser.close() hang the stage. CDP-attached browsers are
        # operator-owned; if closing stalls, leave them alive and continue.
        if browser is not None:
            try:
                await _bounded(browser.close(), _int_env("ALISX_STATE_RESTORE_CLOSE_TIMEOUT_SEC", 5), fallback=None)
            except Exception:
                pass
    return snap


def run_state_restoration(input_dir: str | Path = "data/input", reports_dir: str | Path = "data/reports", *, attacker_cdp: str | None = None, victim_cdp: str | None = None) -> list[StateSnapshot]:
    reports_dir = Path(reports_dir); reports_dir.mkdir(parents=True, exist_ok=True)
    routes = _candidate_routes(input_dir, int(os.getenv("ALISX_STATE_RESTORE_ROUTE_LIMIT", "12")))
    max_routes = int(os.getenv("ALISX_STATE_RESTORE_MAX_ROUTES", "5"))
    results: list[StateSnapshot] = []
    async def main():
        out: list[StateSnapshot] = []
        if attacker_cdp:
            out.append(await _restore_role(attacker_cdp, Role.ATTACKER, routes, max_routes))
        if victim_cdp:
            out.append(await _restore_role(victim_cdp, Role.VICTIM, routes, max_routes))
        return out
    if not _truthy("ALISX_STATE_RESTORATION", "true"):
        results = [StateSnapshot(role="both", ready=False, errors=["disabled"])]
    elif attacker_cdp or victim_cdp:
        stage_timeout = _int_env("ALISX_STATE_RESTORATION_TIMEOUT_SEC", 300)
        try:
            results = asyncio.run(asyncio.wait_for(main(), timeout=max(1, stage_timeout)))
        except asyncio.TimeoutError:
            results = [StateSnapshot(role="both", ready=False, errors=[f"stage_timeout>{stage_timeout}s; skipped to keep full-auto alive"])]
        except Exception as exc:
            results = [StateSnapshot(role="both", ready=False, errors=[f"{type(exc).__name__}: {str(exc)[:300]}"])]
    else:
        results = [StateSnapshot(role="both", ready=False, errors=["no_cdp"])]
    data = [asdict(x) for x in results]
    (reports_dir / "STATE_RESTORATION.json").write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    lines = ["# ALIS X — State Restoration", "", "Purpose: preserve/validate live browser state before replay and proof execution.", "", f"candidate_routes={len(routes)}"]
    for r in results:
        lines += ["", f"## {r.role}", f"- ready: **{r.ready}**", f"- likely_logged_in: **{r.likely_logged_in}**", f"- current_url: `{r.current_url}`", f"- cookies: **{r.cookies}**", f"- has_runtime_token: **{r.has_runtime_token}**", f"- routes_restored: **{len(r.routes_restored)}**"]
        if r.errors:
            lines.append("- errors:")
            for e in r.errors[:8]: lines.append(f"  - `{e}`")
    (reports_dir / "STATE_RESTORATION.md").write_text("\n".join(lines), encoding="utf-8")
    return results
