from __future__ import annotations

import asyncio
import json
import re
import time
from typing import Any, Awaitable, Callable

from playwright.async_api import Browser, Page, async_playwright

from .auth_detector import AuthDetector, NetworkLedger, is_2fa_url_or_text, is_logged_in_url_or_text
from .config import MapperConfig
from .errors import SnapshotError
from .models import CapturedEndpoint, CsrfTokenRecord, SessionState
from .state_machine import Stage1StateMachine

InputWaiter = Callable[[str], Awaitable[None]]
LogFn = Callable[[str], None]
TOKEN_RE = re.compile(r"(?i)(bearer\s+[A-Za-z0-9._=-]+|eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+|token['\"\s:=]+[A-Za-z0-9._=-]{12,}|jwt['\"\s:=]+[A-Za-z0-9._=-]{12,}|csrf['\"\s:=]+[A-Za-z0-9._=-]{8,})")
CSRF_HEADER_RE = re.compile(r"^(x-csrf-token|x-xsrf-token|csrf-token)$", re.I)
CSRF_FIELD_RE = re.compile(r"csrf|xsrf|token", re.I)


def _headers_to_str(headers: dict[str, Any] | None) -> dict[str, str]:
    return {str(k): str(v) for k, v in (headers or {}).items()}


async def default_enter_waiter(prompt: str) -> None:
    loop = asyncio.get_running_loop()
    await loop.run_in_executor(None, input, prompt)


class ManualToAutoHandshake:
    def __init__(self, config: MapperConfig, log: LogFn = print) -> None:
        self.config = config
        self.log = log
        self.machine = Stage1StateMachine()
        self.ledger = NetworkLedger()
        self.detector = AuthDetector(config)
        self._auth_seen = asyncio.Event()
        self._ws_tokens: list[dict[str, Any]] = []
        self._csrf_mapping: dict[str, dict[str, Any]] = {}

    async def run(self, wait_for_enter: InputWaiter = default_enter_waiter) -> SessionState:
        self.config.validate()
        self.log(f"[ATTACHING] Connecting to Chrome CDP at {self.config.chrome_debug_url}")
        async with async_playwright() as pw:
            try:
                browser = await pw.chromium.connect_over_cdp(self.config.chrome_debug_url)
                page = await self._pick_page(browser)
                if page is None:
                    raise SnapshotError("No open page found in attached Chrome browser")
                self.machine.transition("LISTENING", "CDP connected and active page selected")
                await self._wire_network(page)
                self.log("[LISTENING] Login manually in the attached browser. Pass CAPTCHA/2FA manually if present.")
                await self._auth_seen.wait()
                self.machine.transition("AUTH_MARKER_SEEN", "successful auth marker observed")
                await self._wait_for_2fa_completion(page)
                await self._wait_for_stability(page)
                self.log("[AUTH_MARKER_SEEN] Marker observed and state appears stable. Press ENTER to snapshot.")
                await wait_for_enter("Press ENTER after 2FA/redirects are complete: ")
                await self._wait_for_stability(page)
                self.machine.transition("SNAPSHOTTING", "operator confirmed stable session")
                state = await self._snapshot(page)
                self.machine.transition("DETACHED", "session captured; CDP will be disconnected")
                return state
            except Exception:
                if self.machine.state not in {"FAILED", "DETACHED"}:
                    try:
                        self.machine.transition("FAILED", "exception during handshake")
                    except Exception:
                        pass
                raise

    async def _pick_page(self, browser: Browser) -> Page | None:
        pages: list[Page] = []
        for ctx in browser.contexts:
            pages.extend(ctx.pages)
        allowed = [p for p in pages if self.config.is_allowed_url(p.url)]
        return allowed[-1] if allowed else (pages[-1] if pages else None)

    def _record_csrf_from_headers(self, headers: dict[str, str], url: str, source_page_url: str | None) -> None:
        now = time.time()
        for name, value in headers.items():
            if CSRF_HEADER_RE.match(name) and value:
                key = source_page_url or url
                self._csrf_mapping[key] = {
                    "token_name": name,
                    "token_value": value,
                    "source_page_url": source_page_url,
                    "endpoint_url": url,
                    "header_name": name,
                    "captured_at_epoch": now,
                    "ttl_seconds": self.config.csrf_ttl_seconds,
                }

    async def _wire_network(self, page: Page) -> None:
        cdp = await page.context.new_cdp_session(page)
        await cdp.send("Network.enable")

        def on_request(params: dict[str, Any]) -> None:
            req = params.get("request", {})
            url = str(req.get("url", ""))
            if not self.config.is_allowed_url(url):
                return
            headers = _headers_to_str(req.get("headers"))
            self.ledger.request_seen(
                request_id=str(params.get("requestId", "")),
                url=url,
                method=str(req.get("method", "GET")),
                headers=headers,
                post_data=req.get("postData"),
            )
            ep = self.ledger.requests.get(str(params.get("requestId", "")))
            if ep:
                ep.source_page_url = page.url
            self._record_csrf_from_headers(headers, url, page.url)

        def on_response(params: dict[str, Any]) -> None:
            res = params.get("response", {})
            request_id = str(params.get("requestId", ""))
            url = str(res.get("url", ""))
            if not self.config.is_allowed_url(url):
                return
            headers = _headers_to_str(res.get("headers"))
            endpoint = self.ledger.response_seen(
                request_id=request_id,
                status=int(res.get("status", 0) or 0),
                headers=headers,
                content_type=str(res.get("mimeType", "") or "") or None,
            )
            if endpoint:
                endpoint.source_page_url = endpoint.source_page_url or page.url
                self._record_csrf_from_headers(headers, url, page.url)
                marker = self.detector.marker_for(endpoint, request_id=request_id)
                if marker:
                    self.ledger.markers.append(marker)
                    self.log(f"[LISTENING] Auth marker: {marker.method} {marker.status} {marker.url}")
                    self._auth_seen.set()

        def on_ws_frame(params: dict[str, Any]) -> None:
            if not self.config.capture_websocket_auth:
                return
            frame = params.get("response") or params.get("request") or {}
            payload = str(frame.get("payloadData") or "")
            if not payload:
                return
            for match in TOKEN_RE.finditer(payload[:5000]):
                self._ws_tokens.append({
                    "direction": "received" if "Received" in str(params) else "sent",
                    "value": match.group(0),
                    "request_id": str(params.get("requestId", "")),
                    "captured_at_epoch": time.time(),
                    "source": "websocket_frame",
                })

        cdp.on("Network.requestWillBeSent", on_request)
        cdp.on("Network.responseReceived", on_response)
        cdp.on("Network.webSocketFrameReceived", on_ws_frame)
        cdp.on("Network.webSocketFrameSent", on_ws_frame)

    async def _cookie_digest(self, page: Page) -> str:
        cdp = await page.context.new_cdp_session(page)
        try:
            cookies = (await cdp.send("Network.getCookies", {"urls": [self.config.target_origin, page.url]})).get("cookies", [])
        except Exception:
            cookies = await page.context.cookies([self.config.target_origin, page.url])
        compact = sorted((c.get("name"), c.get("value"), c.get("expires")) for c in cookies)
        return json.dumps(compact, sort_keys=True, default=str)

    async def _wait_for_stability(self, page: Page) -> dict[str, Any]:
        max_ms = max(0, self.config.auth_stability_wait_ms)
        step = max(250, self.config.auth_stability_sample_ms)
        started = time.time()
        last = await self._cookie_digest(page)
        stable_for = 0
        while (time.time() - started) * 1000 < max_ms:
            await page.wait_for_timeout(step)
            cur = await self._cookie_digest(page)
            if cur == last:
                stable_for += step
                if stable_for >= min(2000, max_ms):
                    return {"stable": True, "stable_for_ms": stable_for, "url": page.url}
            else:
                stable_for = 0
                last = cur
        return {"stable": stable_for > 0, "stable_for_ms": stable_for, "url": page.url}


    async def _wait_for_2fa_completion(self, page: Page) -> dict[str, Any]:
        """Wait through manual MFA/2FA/verification pages before snapshot.

        This is intentionally conservative: it never tries to solve 2FA.
        The operator completes it in the attached browser; we only wait until
        the visible page no longer looks like an MFA challenge or until the
        configured timeout expires.
        """
        timeout_ms = 60000
        step_ms = 1000
        started = time.time()
        last_state = {"url": page.url, "looks_2fa": False, "looks_logged_in": False}

        while (time.time() - started) * 1000 < timeout_ms:
            try:
                url = page.url or ""
                text = await page.evaluate("""
                    () => {
                      const body = document.body ? document.body.innerText : '';
                      return String(body).slice(0, 5000);
                    }
                """)
            except Exception:
                url = page.url or ""
                text = ""

            combined = f"{url}\n{text}"
            looks_2fa = is_2fa_url_or_text(combined)
            looks_logged_in = is_logged_in_url_or_text(combined)
            last_state = {"url": url, "looks_2fa": looks_2fa, "looks_logged_in": looks_logged_in}

            if looks_logged_in and not looks_2fa:
                return {**last_state, "completed": True}
            if not looks_2fa:
                return {**last_state, "completed": True}

            self.log("[AUTH_MARKER_SEEN] 2FA/MFA/verification page detected. Complete it in Chrome; waiting...")
            await page.wait_for_timeout(step_ms)

        return {**last_state, "completed": False, "timeout_ms": timeout_ms}

    async def _snapshot_storage(self, page: Page) -> dict[str, Any]:
        return await page.evaluate("""
        () => {
          const copy = (storage) => {
            const out = {};
            for (let i = 0; i < storage.length; i++) {
              const k = storage.key(i);
              out[k] = storage.getItem(k);
            }
            return out;
          };
          return {localStorage: copy(window.localStorage), sessionStorage: copy(window.sessionStorage)};
        }
        """)

    async def _snapshot_indexed_db(self, page: Page) -> dict[str, Any]:
        if not self.config.capture_indexed_db:
            return {}
        return await page.evaluate("""
        async () => {
          if (!('indexedDB' in window) || !indexedDB.databases) return {};
          const dbInfos = await indexedDB.databases();
          const out = {};
          const openDb = (name) => new Promise((resolve) => {
            const req = indexedDB.open(name);
            req.onsuccess = () => resolve(req.result);
            req.onerror = () => resolve(null);
            req.onblocked = () => resolve(null);
          });
          for (const info of dbInfos.slice(0, 20)) {
            if (!info.name) continue;
            const db = await openDb(info.name);
            if (!db) continue;
            out[info.name] = {version: db.version, stores: {}};
            for (const storeName of Array.from(db.objectStoreNames).slice(0, 50)) {
              out[info.name].stores[storeName] = await new Promise((resolve) => {
                const tx = db.transaction(storeName, 'readonly');
                const store = tx.objectStore(storeName);
                const req = store.getAll(undefined, 20);
                req.onsuccess = () => {
                  const records = req.result || [];
                  const text = JSON.stringify(records).slice(0, 5000);
                  const authLike = [];
                  for (const key of ['token','jwt','auth','session','csrf','xsrf','access']) if (text.toLowerCase().includes(key)) authLike.push(key);
                  resolve({keyPath: store.keyPath || null, count_sampled: records.length, auth_like_keys: authLike, sample_records: records.slice(0, 5)});
                };
                req.onerror = () => resolve({error: 'read_failed'});
              });
            }
            db.close();
          }
          return out;
        }
        """)

    async def _snapshot_sw_cache(self, page: Page) -> dict[str, Any]:
        if not self.config.capture_service_worker_cache:
            return {}
        return await page.evaluate("""
        async () => {
          const out = {service_workers: [], cache_names: []};
          try {
            if (navigator.serviceWorker && navigator.serviceWorker.getRegistrations) {
              out.service_workers = (await navigator.serviceWorker.getRegistrations()).map(r => ({scope: r.scope, active: !!r.active, installing: !!r.installing, waiting: !!r.waiting}));
            }
          } catch(e) { out.service_worker_error = String(e); }
          try {
            if (window.caches && caches.keys) out.cache_names = await caches.keys();
          } catch(e) { out.cache_error = String(e); }
          return out;
        }
        """)

    async def _extract_dom_csrf(self, page: Page) -> dict[str, dict[str, Any]]:
        data = await page.evaluate("""
        () => {
          const out = {};
          const now = Date.now() / 1000;
          for (const f of document.querySelectorAll('form')) {
            const action = (() => { try { return new URL(f.getAttribute('action') || location.href, location.href).href } catch { return location.href }})();
            for (const el of f.querySelectorAll('input[type=hidden],input[name],meta[name],meta[property]')) {
              const name = el.getAttribute('name') || el.getAttribute('property') || '';
              const value = el.getAttribute('value') || el.getAttribute('content') || '';
              if (/csrf|xsrf|token/i.test(name) && value) out[action] = {token_name:name, token_value:value, source_page_url:location.href, endpoint_url:action, form_field_name:name, captured_at_epoch:now};
            }
          }
          return out;
        }
        """)
        for v in data.values():
            v["ttl_seconds"] = self.config.csrf_ttl_seconds
        return data

    async def _snapshot(self, page: Page) -> SessionState:
        try:
            target_origin = self.config.target_origin
            stability = await self._wait_for_stability(page)
            cdp = await page.context.new_cdp_session(page)
            try:
                cookies = (await cdp.send("Network.getCookies", {"urls": [target_origin, page.url]})).get("cookies", [])
            except Exception:
                cookies = await page.context.cookies([target_origin, page.url])
            storage = await self._snapshot_storage(page)
            indexed_db = await self._snapshot_indexed_db(page)
            sw_cache = await self._snapshot_sw_cache(page)
            self._csrf_mapping.update(await self._extract_dom_csrf(page))
            ua = await page.evaluate("() => navigator.userAgent")
            lang = await page.evaluate("() => navigator.language || ''")
            ch = await page.evaluate("() => navigator.userAgentData ? navigator.userAgentData.brands.map(b => `${b.brand};v=${b.version}`).join(', ') : ''")
            static_headers = {"User-Agent": str(ua), "Accept-Language": str(lang)}
            if ch:
                static_headers["Sec-CH-UA"] = str(ch)
            return SessionState(
                target_origin=target_origin,
                source_page_url=page.url,
                cookies=list(cookies),
                local_storage={str(k): str(v) for k, v in (storage.get("localStorage") or {}).items()},
                session_storage={str(k): str(v) for k, v in (storage.get("sessionStorage") or {}).items()},
                static_headers=static_headers,
                auth_markers=self.ledger.markers,
                captured_endpoints=self.ledger.endpoints,
                indexed_db=indexed_db or {},
                service_worker_cache=sw_cache or {},
                ws_tokens=self._ws_tokens[:100],
                csrf_mapping=self._csrf_mapping,
                session_stability=stability,
            )
        except Exception as exc:
            raise SnapshotError(f"Failed to capture session state: {exc}") from exc
