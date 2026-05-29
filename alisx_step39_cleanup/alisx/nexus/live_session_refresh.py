from __future__ import annotations

import asyncio
import json
import os
from alisx.core.env_policy import env_target_url
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse, urlunparse

from alisx.capture.dual_browser import AttachedCDPCapture
from alisx.core.config import SafetyConfig
from alisx.core.loader import load_dir
from alisx.core.models import Role
from alisx.core.targeting import is_target_url


def _enabled(name: str, default: str = "false") -> bool:
    return os.getenv(name, default).strip().lower() in {"1", "true", "yes", "on"}


@dataclass
class RefreshAction:
    role: str
    action: str
    url: str
    status: str
    details: dict[str, Any] = field(default_factory=dict)


@dataclass
class LiveRefreshResult:
    started_at: float
    finished_at: float
    actions: list[RefreshAction]
    capture_stats: dict[str, int]

    @property
    def duration_sec(self) -> float:
        return round(self.finished_at - self.started_at, 3)


class LiveSessionRefresher:
    """Refresh live Chrome sessions and capture fresh session-bound traffic before verification.

    The goal is to reduce REPLAY_FAILED by keeping the real browser context alive:
    - reconnect to existing attacker/victim Chrome CDP;
    - re-wire ALIS response listeners into the live contexts;
    - snapshot current logged-in tabs without touching them by default;
    - optionally reload/revisit target-owned routes only when explicitly enabled;
    - let the browser produce fresh cookies/CSRF/session-bound requests only in fallback mode;
    - write fresh envelopes into data/input before NEXUS/verify/auto-attack when fallback is enabled.

    It does not press submit buttons, does not perform destructive actions, and only
    navigates/fetches same-target URLs already observed or configured in .env.
    """

    def __init__(
        self,
        input_dir: str | Path = "data/input",
        reports_dir: str | Path = "data/reports",
        attacker_cdp: str | None = None,
        victim_cdp: str | None = None,
        keep_secrets: bool = True,
        max_routes: int | None = None,
        wait_ms: int | None = None,
    ) -> None:
        self.input_dir = Path(input_dir)
        self.reports_dir = Path(reports_dir)
        self.attacker_cdp = attacker_cdp or os.getenv("ALISX_ATTACKER_CDP", "http://127.0.0.1:9222")
        self.victim_cdp = victim_cdp or os.getenv("ALISX_VICTIM_CDP", "http://127.0.0.1:9333")
        self.keep_secrets = keep_secrets
        self.max_routes = max_routes if max_routes is not None else int(os.getenv("ALISX_LIVE_REFRESH_MAX_ROUTES", "0"))
        # This is a small settle delay, not a 5-minute sleep. 5-minute behavior is
        # controlled by ALISX_LIVE_REFRESH_SKIP_IF_RECENT_SECONDS below.
        raw_wait = wait_ms if wait_ms is not None else int(os.getenv("ALISX_LIVE_REFRESH_WAIT_MS", "2500"))
        self.wait_ms = max(500, min(int(raw_wait), int(os.getenv("ALISX_LIVE_REFRESH_MAX_SETTLE_MS", "5000"))))
        self.skip_if_recent_seconds = int(os.getenv("ALISX_LIVE_REFRESH_SKIP_IF_RECENT_SECONDS", "300"))
        self.rounds = max(1, int(os.getenv("ALISX_LIVE_REFRESH_ROUNDS", "1")))
        self.reload_current = (os.getenv("ALISX_LIVE_REFRESH_RELOAD_CURRENT", "false").strip().lower() in {"1", "true", "yes", "on"}) and not (os.getenv("ALISX_NO_PAGE_REFRESH", "true").strip().lower() in {"1", "true", "yes", "on"})
        self.reports_dir.mkdir(parents=True, exist_ok=True)
        self.input_dir.mkdir(parents=True, exist_ok=True)
        self.cfg = SafetyConfig.from_env()
        self.actions: list[RefreshAction] = []

    def run(self) -> LiveRefreshResult:
        return asyncio.run(self.arun())

    async def arun(self) -> LiveRefreshResult:
        started = time.time()
        cap = AttachedCDPCapture(self.cfg, input_dir=self.input_dir, keep_secrets=self.keep_secrets)
        try:
            from playwright.async_api import async_playwright
        except Exception as exc:  # pragma: no cover
            self.actions.append(RefreshAction("system", "playwright", "", "error", {"error": str(exc)}))
            return self._finish(started, cap)

        if self._has_recent_capture():
            self.actions.append(RefreshAction("system", "skip_recent_capture", str(self.input_dir), "ok", {"seconds": self.skip_if_recent_seconds}))
            result = self._finish(started, cap)
            self.write_report(result)
            return result

        routes = self._known_routes()
        async with async_playwright() as p:
            attacker_browser = await self._connect(p, self.attacker_cdp, "attacker")
            victim_browser = await self._connect(p, self.victim_cdp, "victim")
            if attacker_browser:
                await cap._wire_browser(attacker_browser, "attacker", None)
            if victim_browser:
                await cap._wire_browser(victim_browser, "victim", None)

            if attacker_browser:
                await self._refresh_browser(attacker_browser, "attacker", routes)
            if victim_browser:
                await self._refresh_browser(victim_browser, "victim", routes)

            # Allow pending XHR/fetch requests to complete and be captured.
            await asyncio.sleep(max(0.2, self.wait_ms / 1000.0))

            # Do not close the user's real Chrome windows. Disconnect only by leaving async context.
        result = self._finish(started, cap)
        self.write_report(result)
        return result

    async def _connect(self, p: Any, cdp: str, role: str) -> Any | None:
        try:
            browser = await p.chromium.connect_over_cdp(cdp)
            self.actions.append(RefreshAction(role, "connect_cdp", cdp, "ok"))
            return browser
        except Exception as exc:
            self.actions.append(RefreshAction(role, "connect_cdp", cdp, "error", {"error": str(exc)[:500]}))
            return None

    async def _refresh_browser(self, browser: Any, role: str, routes: list[str]) -> None:
        contexts = list(getattr(browser, "contexts", []) or [])
        if not contexts:
            self.actions.append(RefreshAction(role, "context", "", "missing"))
            return
        context = contexts[0]
        pages = list(getattr(context, "pages", []) or [])
        if not pages:
            page = await context.new_page()
            pages = [page]
        page = pages[0]

        # Snapshot visible logged-in tabs. Reload is optional because many platforms
        # treat forced reload loops as automation and may invalidate session state.
        for pg in pages[: int(os.getenv("ALISX_LIVE_REFRESH_MAX_TABS", "2"))]:
            try:
                current = getattr(pg, "url", "") or ""
                if current and self._in_target(current):
                    if self.reload_current:
                        await pg.reload(wait_until="domcontentloaded", timeout=15000)
                        self.actions.append(RefreshAction(role, "reload_tab", current, "ok"))
                    else:
                        self.actions.append(RefreshAction(role, "snapshot_tab", current, "ok"))
                    await pg.wait_for_timeout(self.wait_ms)
            except Exception as exc:
                self.actions.append(RefreshAction(role, "snapshot_or_reload_tab", getattr(pg, "url", ""), "error", {"error": str(exc)[:400]}))

        if not _enabled("ALISX_RECRAWL_KNOWN_ROUTES", "false"):
            return

        # Revisit a small number of same-origin UI routes. Avoid direct API navigation;
        # let the app call APIs naturally. Rounds are intentionally low.
        for _round in range(self.rounds):
            for route in routes[: self.max_routes]:
                try:
                    await page.goto(route, wait_until="domcontentloaded", timeout=18000)
                    self.actions.append(RefreshAction(role, "revisit_route", route, "ok", {"round": _round + 1}))
                    await page.wait_for_timeout(self.wait_ms)
                except Exception as exc:
                    self.actions.append(RefreshAction(role, "revisit_route", route, "error", {"round": _round + 1, "error": str(exc)[:400]}))


    def _has_recent_capture(self) -> bool:
        if self.skip_if_recent_seconds <= 0:
            return False
        try:
            newest = 0.0
            for path in self.input_dir.glob("*.json"):
                try:
                    newest = max(newest, path.stat().st_mtime)
                except Exception:
                    pass
            return newest > 0 and (time.time() - newest) < self.skip_if_recent_seconds
        except Exception:
            return False

    def _known_routes(self) -> list[str]:
        urls: list[str] = []
        target_url = env_target_url().strip()
        if target_url:
            urls.append(target_url)
        try:
            envs = load_dir(self.input_dir)
        except Exception:
            envs = []
        for e in envs:
            if e.role not in {Role.ATTACKER, Role.VICTIM}:
                continue
            if not e.url or not self._in_target(e.url):
                continue
            route = self._to_ui_route(e.url)
            if route:
                urls.append(route)
        # Prefer high-value UI-ish routes and remove duplicates.
        dedup: list[str] = []
        seen: set[str] = set()
        for u in sorted(urls, key=self._route_score, reverse=True):
            if u not in seen:
                seen.add(u)
                dedup.append(u)
        return dedup

    def _to_ui_route(self, url: str) -> str | None:
        try:
            p = urlparse(url)
        except Exception:
            return None
        if not p.scheme.startswith("http") or not p.netloc:
            return None
        path = p.path or "/"
        low = path.lower()
        # Skip static assets and obvious API endpoints for page navigation.
        if any(x in low for x in ("/_next/", ".js", ".css", ".png", ".jpg", ".svg", "/cdn", "/assets/", "/fonts/")):
            return None
        if any(low.startswith(x) for x in ("/api/", "/graphql", "/v1/", "/v2/", "/rest/")):
            return None
        # Drop query/fragment to avoid repeating stateful query actions.
        return urlunparse((p.scheme, p.netloc, path or "/", "", "", ""))

    def _route_score(self, url: str) -> int:
        low = url.lower()
        score = 0
        for term in ("security", "session", "profile", "account", "wallet", "billing", "affiliate", "referral", "developer", "api", "settings", "team", "org"):
            if term in low:
                score += 10
        if url == (env_target_url()):
            score += 100
        return score

    def _in_target(self, url: str) -> bool:
        try:
            return is_target_url(url, self.cfg.target_domains)
        except Exception:
            return True

    def _finish(self, started: float, cap: AttachedCDPCapture) -> LiveRefreshResult:
        cap._write_capture_summary()
        return LiveRefreshResult(started_at=started, finished_at=time.time(), actions=self.actions, capture_stats=cap.stats.as_dict())

    def write_report(self, result: LiveRefreshResult) -> None:
        data = {
            "started_at": result.started_at,
            "finished_at": result.finished_at,
            "duration_sec": result.duration_sec,
            "capture_stats": result.capture_stats,
            "actions": [asdict(a) for a in result.actions],
        }
        (self.reports_dir / "LIVE_SESSION_REFRESH.json").write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
        counts: dict[str, int] = {}
        for a in result.actions:
            counts[a.status] = counts.get(a.status, 0) + 1
        lines = [
            "# Live Session Refresh",
            "",
            "Refreshes the already logged-in Chrome sessions before verification/auto-attack to reduce replay failures.",
            "",
            f"- duration: **{result.duration_sec}s**",
            f"- fresh captured attacker: **{result.capture_stats.get('attacker', 0)}**",
            f"- fresh captured victim: **{result.capture_stats.get('victim', 0)}**",
            f"- skipped out of scope: **{result.capture_stats.get('skipped_out_of_scope', 0)}**",
            "",
            "## Status counts",
        ]
        for k, v in sorted(counts.items()):
            lines.append(f"- `{k}`: `{v}`")
        lines.append("")
        lines.append("## Actions")
        for a in result.actions[:200]:
            lines.append(f"- **{a.role}** `{a.action}` `{a.status}` — {a.url} {a.details if a.details else ''}")
        (self.reports_dir / "LIVE_SESSION_REFRESH.md").write_text("\n".join(lines), encoding="utf-8")


def run_live_session_refresh(
    input_dir: str | Path = "data/input",
    reports_dir: str | Path = "data/reports",
    attacker_cdp: str | None = None,
    victim_cdp: str | None = None,
    keep_secrets: bool = True,
    max_routes: int | None = None,
    wait_ms: int | None = None,
) -> LiveRefreshResult:
    return LiveSessionRefresher(input_dir, reports_dir, attacker_cdp, victim_cdp, keep_secrets, max_routes, wait_ms).run()
