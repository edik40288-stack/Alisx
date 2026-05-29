from __future__ import annotations

import asyncio
import hashlib
import json
import os
import re
import time
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse

from alisx.analyzers.capabilities import sensitive_paths
from alisx.nexus.proof_hardening import redact_text
from alisx.nexus.header_sanitizer import sanitize_headers
from alisx.core.models import Role
from alisx.core.rate_control import backoff_after_response, wait_for_slot
from alisx.core.env_policy import env_target_url
from alisx.nexus.human_paced_guard import HumanPaceConfig, HumanPaceState, human_turn_delay, paced_goto, paced_reload, settle

SECRET_HEADERS = {"authorization", "cookie", "set-cookie", "x-csrf-token", "x-xsrf-token", "csrf-token"}
PSEUDO_HEADERS = {":authority", ":method", ":path", ":scheme"}
HOP_HEADERS = {
    "host", "content-length", "connection", "accept-encoding", "proxy-connection", "te", "trailer", "upgrade",
    "sec-fetch-site", "sec-fetch-mode", "sec-fetch-dest", "sec-fetch-user", "sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform",
    "user-agent", "cookie", "priority",
}
# Browser fetch cannot set Cookie and should let the browser set Origin/User-Agent/Sec-*.
# Authorization is intentionally NOT forbidden: modern fetch permits it and many APIs need it.
BROWSER_FORBIDDEN = HOP_HEADERS | PSEUDO_HEADERS | {"origin", "referer"}
JWT_RE = re.compile(r"eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}")


def _hash(v: Any) -> str:
    return hashlib.sha256(json.dumps(v, sort_keys=True, default=str, ensure_ascii=False).encode()).hexdigest()


def _body_str(body: Any) -> str | None:
    if body is None:
        return None
    if isinstance(body, str):
        return body
    return json.dumps(body, ensure_ascii=False, default=str)


def _parse_text(text: str) -> Any:
    try:
        return json.loads(text)
    except Exception:
        return text[:500_000]


def _truthy_env(name: str, default: str = "false") -> bool:
    return os.getenv(name, default).strip().lower() in {"1", "true", "yes", "on"}


def operator_headers(headers: dict[str, str] | None, *, browser: bool = False) -> dict[str, str]:
    """Add operator identity only where it is safe.

    Browser replay is validation-first. Extra custom headers can trigger CORS
    preflights and break otherwise valid requests, so operator headers are
    disabled for browser fetch unless ALISX_OPERATOR_HEADERS_IN_BROWSER=true.
    """
    out = dict(headers or {})
    if browser and not _truthy_env("ALISX_OPERATOR_HEADERS_IN_BROWSER", "false"):
        return out
    operator = os.getenv("ALISX_OPERATOR_ID", "kraeved")
    out.setdefault("X-ALIS-Operator", operator)
    out.setdefault("X-Requested-By", operator)
    return out


def clean_headers(headers: dict[str, str] | None, *, auth: str = "keep", browser: bool = False, runtime_auth: str | None = None) -> dict[str, str]:
    raw = operator_headers(headers, browser=browser)
    keep = auth == "keep"
    prefer_runtime = os.getenv("ALISX_PREFER_RUNTIME_AUTH", "true").strip().lower() in {"1", "true", "yes", "on"}
    return sanitize_headers(
        raw,
        browser=browser,
        keep_secrets=keep,
        runtime_auth=runtime_auth if keep else None,
        prefer_runtime_auth=prefer_runtime,
        bad_auth=(auth == "bad"),
    )


def _looks_invalid_token(body: Any) -> bool:
    try:
        text = json.dumps(body, default=str).lower() if not isinstance(body, str) else body.lower()
    except Exception:
        text = str(body).lower()
    return any(x in text for x in ("invalid token", "jwt", "token expired", "unauthorized", "invalid signature"))


@dataclass
class LiveReplayResult:
    status: int | None
    body: Any
    body_hash: str
    sensitive_paths: list[str]
    error: str | None
    elapsed_ms: int
    engine: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "body": self.body,
            "body_hash": self.body_hash,
            "sensitive_paths": self.sensitive_paths,
            "error": self.error,
            "elapsed_ms": self.elapsed_ms,
            "engine": self.engine,
        }


class LiveBrowserReplayer:
    """Unified replay/execution core.

    Live fallback core. The professional request-first path lives above this
    layer in CDPFetcher/CDPNativeReplay. Browser interaction is now a fallback,
    not the default, because captured tokens/headers usually remain valid long
    enough and forced page navigation can break SPA/OAuth state.
    """

    def __init__(self, attacker_cdp: str | None = None, victim_cdp: str | None = None, playwright: Any = None):
        self.attacker_cdp = attacker_cdp
        self.victim_cdp = victim_cdp
        self._pw = playwright
        self._own_pw = False
        self._browsers: dict[str, Any] = {}
        self._pages: dict[str, Any] = {}
        self._contexts: dict[str, Any] = {}
        self._runtime_auth: dict[str, str | None] = {}
        self._pace_cfg = HumanPaceConfig.from_env()
        self._pace_states: dict[str, HumanPaceState] = {}

    async def __aenter__(self) -> "LiveBrowserReplayer":
        if not self._pw and (self.attacker_cdp or self.victim_cdp):
            from playwright.async_api import async_playwright
            self._pw = await async_playwright().start()
            self._own_pw = True
        return self

    async def __aexit__(self, *_exc: Any) -> None:
        # Do not close the user's Chrome. Closing the CDP connection is enough.
        for b in list(self._browsers.values()):
            try:
                await b.close()
            except Exception:
                pass
        if self._own_pw and self._pw:
            await self._pw.stop()

    def _cdp_for(self, role: Role) -> str | None:
        if role == Role.ATTACKER:
            return self.attacker_cdp or os.getenv("ALISX_ATTACKER_CDP")
        if role == Role.VICTIM:
            return self.victim_cdp or os.getenv("ALISX_VICTIM_CDP")
        return None

    def _pace_state_for_page(self, page: Any, role_hint: str = "replay") -> HumanPaceState:
        key = str(id(page))
        if key not in self._pace_states:
            self._pace_states[key] = HumanPaceState(role=role_hint)
        return self._pace_states[key]

    async def _context_page(self, role: Role, target_url: str | None = None) -> tuple[Any, Any] | tuple[None, None]:
        key = role.value if hasattr(role, "value") else str(role)
        if key in self._contexts and key in self._pages:
            page = self._pages[key]
            try:
                if not page.is_closed():
                    return self._contexts[key], page
            except Exception:
                pass
        cdp = self._cdp_for(role)
        if not cdp or not self._pw:
            return None, None
        browser = await self._pw.chromium.connect_over_cdp(cdp)
        self._browsers[key] = browser
        contexts = list(browser.contexts or [])
        if not contexts:
            return None, None
        ctx = contexts[0]
        pages = [p for p in list(ctx.pages or []) if not self._safe_is_closed(p)]
        page = self._select_best_page(pages, target_url) if pages else await ctx.new_page()
        self._contexts[key] = ctx
        self._pages[key] = page
        return ctx, page

    def _safe_is_closed(self, page: Any) -> bool:
        try:
            return bool(page.is_closed())
        except Exception:
            return False

    def _select_best_page(self, pages: list[Any], target_url: str | None) -> Any:
        if not pages:
            return None
        target_host = urlparse(target_url or env_target_url()).netloc.lower()
        # Target is env-only; do not infer from ALISX_TARGET_DOMAINS or CLI args.
        scored = []
        for p in pages:
            u = getattr(p, "url", "") or ""
            lu = u.lower()
            score = 0
            if target_host and target_host in lu:
                score += 50
            if any(x in lu for x in ("dashboard", "settings", "profile", "wallet", "affiliate", "account")):
                score += 20
            if lu.startswith("http"):
                score += 5
            if any(x in lu for x in ("devtools://", "chrome://", "about:blank")):
                score -= 50
            scored.append((score, p))
        scored.sort(key=lambda x: x[0], reverse=True)
        return scored[0][1]

    async def snapshot(self, role: Role) -> dict[str, Any]:
        ctx, page = await self._context_page(role)
        if not ctx or not page:
            return {"ready": False, "reason": "no_context"}
        try:
            cookies = await ctx.cookies()
        except Exception:
            cookies = []
        storage = await self._storage_snapshot(page)
        token = await self._runtime_token(ctx, page)
        url = getattr(page, "url", "")
        return {
            "ready": True,
            "url": url,
            "cookies": len(cookies),
            "has_runtime_token": bool(token),
            "localStorage_keys": sorted(list(storage.get("localStorage", {}).keys()))[:30],
            "sessionStorage_keys": sorted(list(storage.get("sessionStorage", {}).keys()))[:30],
        }

    async def fetch(self, role: Role, method: str, url: str, headers: dict[str, str] | None, body: Any, *, auth_mode: str = "keep", credentials: str | None = None) -> LiveReplayResult:
        start = time.time()
        credentials = credentials or ("include" if auth_mode == "keep" else "omit")
        ctx, page = await self._context_page(role, target_url=url)
        if not ctx or not page:
            return LiveReplayResult(None, None, _hash("no_context"), [], "no_browser_context", int((time.time()-start)*1000), "live:none")

        front_url = self._frontend_url_for(url, headers)
        await self._ensure_frontend(page, front_url)
        runtime_token = await self._runtime_token(ctx, page) if auth_mode == "keep" else None

        # Browser page fetch with runtime token is the strongest validation path for CORS/API flows.
        browser_headers = clean_headers(headers, auth=auth_mode, browser=True, runtime_auth=runtime_token)
        res = await self._page_fetch(page, method, url, browser_headers, body, credentials, start)
        if res.status is not None and not (res.status in {401, 403} and _looks_invalid_token(res.body)):
            return res
        # 401/invalid-token from direct fetch often means captured Authorization was stale.
        # Retry once with browser-owned cookies only before falling through to route/context.
        if res.status in {401, 403} and _looks_invalid_token(res.body):
            # Token cache can become stale during long runs. Force a fresh storage/cookie
            # scan once before degrading to cookie-only replay.
            fresh_token = await self._runtime_token(ctx, page, force_refresh=True) if auth_mode == "keep" else None
            if fresh_token and fresh_token != runtime_token:
                fresh_headers = clean_headers(headers, auth=auth_mode, browser=True, runtime_auth=fresh_token)
                res_fresh = await self._page_fetch(page, method, url, fresh_headers, body, credentials, start)
                if res_fresh.status is not None and not (res_fresh.status in {401, 403} and _looks_invalid_token(res_fresh.body)):
                    return res_fresh
            cookie_only_headers = clean_headers(headers, auth="omit", browser=True, runtime_auth=None)
            res_cookie = await self._page_fetch(page, method, url, cookie_only_headers, body, credentials, start)
            if res_cookie.status is not None and not (res_cookie.status in {401, 403} and _looks_invalid_token(res_cookie.body)):
                return res_cookie

        # If direct page fetch failed, trigger the frontend route/referrer and capture the natural network response.
        route_res = await self._route_trigger(page, url, headers, start)
        if route_res.status is not None:
            return route_res

        # Context request is last: it has cookies, but lacks real page runtime/fingerprint continuity.
        ctx_headers = clean_headers(headers, auth=auth_mode, browser=False, runtime_auth=runtime_token)
        res2 = await self._context_fetch(ctx, method, url, ctx_headers, body, start)
        if res2.status is not None:
            return res2

        err = " | ".join([x for x in [res.error, route_res.error, res2.error] if x]) or "all_live_replay_paths_failed"
        return LiveReplayResult(None, None, _hash(err), [], redact_text(err, 1200), int((time.time()-start)*1000), "live:failed")

    def _frontend_url_for(self, request_url: str, headers: dict[str, str] | None) -> str:
        h = {str(k).lower(): str(v) for k, v in (headers or {}).items() if v is not None}
        ref = h.get("referer") or h.get("referrer") or env_target_url()
        if ref and ref.startswith("http"):
            return ref
        target = env_target_url()
        if target:
            return target if target.startswith("http") else "https://" + target
        p = urlparse(request_url)
        return f"{p.scheme}://{p.netloc}/"

    async def _ensure_frontend(self, page: Any, frontend_url: str) -> None:
        # Session-preserve-first: never refresh/navigate during proof replay unless
        # the operator explicitly enables it. Tokens usually live long enough;
        # reload storms break sessions and trigger edge protections.
        if not _truthy_env("ALISX_REPLAY_ALLOW_NAVIGATION", "false"):
            return
        try:
            cur = urlparse(page.url or "")
            dst = urlparse(frontend_url)
            if not dst.scheme or not dst.netloc:
                return
            same_site = cur.netloc == dst.netloc and cur.scheme == dst.scheme
            if not same_site:
                await paced_goto(page, frontend_url, self._pace_cfg, self._pace_state_for_page(page, "ensure_frontend"), wait_until="domcontentloaded", timeout=int(os.getenv("ALISX_REPLAY_NAV_TIMEOUT_MS", "12000")), reason="ensure frontend navigation")
        except Exception:
            pass

    async def _storage_snapshot(self, page: Any) -> dict[str, Any]:
        try:
            return await page.evaluate(
                """() => {
                    const dump = (s) => { const o = {}; for (let i=0; i<s.length; i++) { const k=s.key(i); o[k]=s.getItem(k); } return o; };
                    return {localStorage: dump(localStorage), sessionStorage: dump(sessionStorage)};
                }"""
            )
        except Exception:
            return {"localStorage": {}, "sessionStorage": {}}

    async def _runtime_token(self, ctx: Any, page: Any, *, force_refresh: bool = False) -> str | None:
        key = str(id(ctx))
        if key in self._runtime_auth and not force_refresh:
            return self._runtime_auth[key]
        candidates: list[tuple[int, str]] = []

        def add_candidates(source_name: str, value: str) -> None:
            lk = source_name.lower()
            base = 10
            if "access" in lk:
                base += 40
            if "idtoken" in lk or "id_token" in lk:
                base += 5
            if "refresh" in lk:
                base -= 25
            if "auth" in lk or "token" in lk:
                base += 15
            for tok in JWT_RE.findall(str(value)):
                # Longer tokens are usually real access/id tokens rather than tiny test strings.
                candidates.append((base + min(len(tok) // 100, 10), tok))

        storage = await self._storage_snapshot(page)
        for bucket in (storage.get("localStorage", {}), storage.get("sessionStorage", {})):
            for k, v in (bucket or {}).items():
                add_candidates(str(k), str(v))
        try:
            for c in await ctx.cookies():
                add_candidates(str(c.get("name", "")), str(c.get("value", "")))
        except Exception:
            pass
        candidates.sort(key=lambda x: x[0], reverse=True)
        token = candidates[0][1] if candidates else None
        self._runtime_auth[key] = token
        return token

    async def _page_fetch(self, page: Any, method: str, url: str, headers: dict[str, str], body: Any, credentials: str, start: float) -> LiveReplayResult:
        payload = {"url": url, "method": method.upper(), "headers": headers, "body": _body_str(body), "credentials": credentials}
        try:
            timeout = max(3, int(os.getenv("ALISX_REPLAY_FETCH_TIMEOUT_MS", "12000")) / 1000)
            wait_for_slot(url, reason="live_page_fetch")
            result = await asyncio.wait_for(page.evaluate(
                """async (p) => {
                    try {
                        const controller = new AbortController();
                        const timeout = setTimeout(() => controller.abort(), p.timeoutMs || 12000);
                        const opts = {method:p.method, headers:p.headers || {}, credentials:p.credentials || 'include', cache:'no-store', signal:controller.signal};
                        if (p.body !== null && p.body !== undefined && !['GET','HEAD'].includes(p.method)) opts.body = p.body;
                        const r = await fetch(p.url, opts);
                        clearTimeout(timeout);
                        const text = await r.text();
                        let body = text;
                        try { body = JSON.parse(text); } catch(e) {}
                        return {status:r.status, body, ok:r.ok, url:r.url};
                    } catch(e) {
                        return {status:null, body:null, error:String(e && e.message ? e.message : e)};
                    }
                }""",
                {**payload, "timeoutMs": int(os.getenv("ALISX_REPLAY_FETCH_TIMEOUT_MS", "12000"))},
            ), timeout=timeout + 2)
            body_obj = result.get("body")
            backoff_after_response(url, result.get("status"), {})
            return LiveReplayResult(result.get("status"), body_obj, _hash(body_obj), sensitive_paths(body_obj), result.get("error"), int((time.time()-start)*1000), "live:page_fetch")
        except Exception as exc:
            return LiveReplayResult(None, None, _hash(str(exc)), [], str(exc)[:1000], int((time.time()-start)*1000), "live:page_fetch")

    async def _route_trigger(self, page: Any, request_url: str, headers: dict[str, str] | None, start: float) -> LiveReplayResult:
        # Route trigger is valuable, but reload/goto can destroy operator state.
        # It is now a true fallback only when explicitly enabled.
        if not _truthy_env("ALISX_REPLAY_ALLOW_NAVIGATION", "false") and not _truthy_env("ALISX_ROUTE_TRIGGER_ALLOW_RELOAD", "false"):
            return LiveReplayResult(None, None, _hash("route_trigger_navigation_disabled"), [], "route_trigger_navigation_disabled", int((time.time()-start)*1000), "live:route_trigger:disabled")
        front_url = self._frontend_url_for(request_url, headers)
        try:
            target = urlparse(request_url)
            def matches(resp: Any) -> bool:
                try:
                    rp = urlparse(resp.url)
                    if target.netloc and rp.netloc != target.netloc:
                        return False
                    if target.path and rp.path != target.path:
                        return False
                    return True
                except Exception:
                    return False
            async with page.expect_response(matches, timeout=int(os.getenv("ALISX_ROUTE_REPLAY_TIMEOUT_MS", "15000"))) as ri:
                # Never press F5/reload in canonical organism mode. If the page
                # is already there, wait for natural traffic; otherwise navigate
                # only when explicit route-trigger navigation is enabled.
                if urlparse(page.url or "").geturl() == front_url:
                    if _truthy_env("ALISX_NO_PAGE_REFRESH", "true"):
                        await human_turn_delay(self._pace_cfg, self._pace_state_for_page(page, "route_trigger"), "route trigger idle wait")
                        await page.wait_for_timeout(max(int(os.getenv("ALISX_NO_REFRESH_WAIT_MS", "1200")), self._pace_cfg.settle_ms))
                    else:
                        await paced_reload(page, self._pace_cfg, self._pace_state_for_page(page, "route_trigger"), wait_until="domcontentloaded", timeout=int(os.getenv("ALISX_REPLAY_NAV_TIMEOUT_MS", "20000")), reason="route trigger reload")
                else:
                    await paced_goto(page, front_url, self._pace_cfg, self._pace_state_for_page(page, "route_trigger"), wait_until="domcontentloaded", timeout=int(os.getenv("ALISX_REPLAY_NAV_TIMEOUT_MS", "20000")), reason="route trigger navigation")
            response = await ri.value
            text = await response.text()
            body_obj = _parse_text(text)
            return LiveReplayResult(response.status, body_obj, _hash(body_obj), sensitive_paths(body_obj), None, int((time.time()-start)*1000), "live:route_trigger")
        except Exception as exc:
            return LiveReplayResult(None, None, _hash(str(exc)), [], str(exc)[:1000], int((time.time()-start)*1000), "live:route_trigger")

    async def _context_fetch(self, ctx: Any, method: str, url: str, headers: dict[str, str], body: Any, start: float) -> LiveReplayResult:
        try:
            kwargs: dict[str, Any] = {"method": method.upper(), "headers": headers, "timeout": int(os.getenv("ALISX_REPLAY_FETCH_TIMEOUT_MS", "20000"))}
            if body is not None and method.upper() not in {"GET", "HEAD"}:
                if isinstance(body, (dict, list)):
                    kwargs["data"] = json.dumps(body, ensure_ascii=False, default=str)
                    kwargs["headers"] = dict(headers or {})
                    kwargs["headers"].setdefault("Content-Type", "application/json")
                else:
                    kwargs["data"] = str(body)
            wait_for_slot(url, reason="live_context_request")
            response = await asyncio.wait_for(ctx.request.fetch(url, **kwargs), timeout=max(3, int(os.getenv("ALISX_REPLAY_FETCH_TIMEOUT_MS", "12000")) / 1000 + 2))
            text = await asyncio.wait_for(response.text(), timeout=5)
            body_obj = _parse_text(text)
            backoff_after_response(url, response.status, dict(response.headers or {}))
            return LiveReplayResult(response.status, body_obj, _hash(body_obj), sensitive_paths(body_obj), None, int((time.time()-start)*1000), "live:context_request")
        except Exception as exc:
            return LiveReplayResult(None, None, _hash(str(exc)), [], str(exc)[:1000], int((time.time()-start)*1000), "live:context_request")


def run_live_replay_core(reports_dir: str | Path = "data/reports", proofs_dir: str | Path = "data/proofs", **_: Any) -> dict[str, Any]:
    """Write a canonical live replay layer manifest.

    Actual live replay needs CDP contexts and concrete request envelopes, so this
    stage declares readiness/evidence inputs and leaves execution to callers that
    provide attacker/victim browser state. It is still part of the mandatory proof
    layer consumed by proof_core_v3.
    """
    from pathlib import Path
    reports = Path(reports_dir); reports.mkdir(parents=True, exist_ok=True)
    payload = {
        "layer": "live_replay_core",
        "role": "mandatory_replay_layer",
        "decision_source": False,
        "requires": ["attacker_cdp", "victim_cdp", "executable_request_envelope"],
        "outputs": ["live_replay_attacker_victim", "replay_validation_evidence"],
        "status": "READY_FOR_ENVELOPES",
    }
    (reports / "LIVE_REPLAY_CORE.json").write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    (reports / "LIVE_REPLAY_CORE.md").write_text("# ALIS X — Live Replay Core\n\nMandatory replay layer. Emits evidence only; final decisions are owned by canonical alisx.decisions.DecisionEngine.\n", encoding="utf-8")
    return payload
