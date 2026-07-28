from __future__ import annotations

from urllib.parse import urlparse
import asyncio
import json
import time
from typing import Any

import requests

from .models import RequestSpec, ResponseRecord


SENSITIVE_HEADER_PARTS = ("authorization", "cookie", "x-csrf", "x-xsrf", "token", "secret")


def host_allowed(url: str, allowed_hosts: list[str]) -> bool:
    host = urlparse(url).hostname or ""
    for allowed in allowed_hosts:
        allowed = allowed.strip().lower()
        if not allowed:
            continue
        if allowed.startswith("*."):
            suffix = allowed[1:].lower()
            if host.lower().endswith(suffix):
                return True
        elif host.lower() == allowed:
            return True
    return False


class IsolatedContext:
    """Fresh verification context per attempt. Supports session and browser isolation."""

    def __init__(self, mode: str = "session", allowed_hosts: list[str] | None = None, network_enabled: bool = True):
        self.mode = mode
        self.allowed_hosts = allowed_hosts or []
        self.network_enabled = network_enabled
        self.session: requests.Session | None = None
        self.browser = None
        self.browser_context = None
        self.page = None

    async def create(self, session_secrets: dict[str, Any]) -> "IsolatedContext":
        if self.mode in {"session", "none"}:
            self.session = requests.Session()
            self._install_session_material(session_secrets)
        elif self.mode == "browser":
            await self._create_browser(session_secrets)
        else:
            raise ValueError(f"Unsupported isolation mode: {self.mode}")
        return self

    def _install_session_material(self, session_secrets: dict[str, Any]) -> None:
        assert self.session is not None
        headers = session_secrets.get("static_headers") or session_secrets.get("headers") or {}
        for k, v in headers.items():
            if v is not None:
                self.session.headers[str(k)] = str(v)
        # Session cookies from CDP-like list or mapping.
        cookies = session_secrets.get("cookies") or []
        if isinstance(cookies, dict):
            for k, v in cookies.items():
                self.session.cookies.set(k, str(v))
        elif isinstance(cookies, list):
            for c in cookies:
                if not isinstance(c, dict):
                    continue
                name = c.get("name")
                value = c.get("value")
                if name is None or value is None:
                    continue
                domain = c.get("domain")
                path = c.get("path") or "/"
                try:
                    self.session.cookies.set(str(name), str(value), domain=domain, path=path)
                except Exception:
                    self.session.cookies.set(str(name), str(value))
        # Bearer candidates from IndexedDB / WebSocket / storage.
        bearer = self._extract_bearer(session_secrets)
        if bearer and "Authorization" not in self.session.headers:
            self.session.headers["Authorization"] = bearer

    def _extract_bearer(self, session_secrets: dict[str, Any]) -> str | None:
        candidates: list[str] = []
        for key in ("ws_tokens", "websocket_auth_signals", "storage_tokens", "auth_tokens"):
            val = session_secrets.get(key)
            if isinstance(val, list):
                candidates += [str(x.get("value") if isinstance(x, dict) else x) for x in val]
            elif isinstance(val, dict):
                candidates += [str(x) for x in val.values()]
        # IndexedDB bounded sample search.
        idx = session_secrets.get("indexed_db") or {}
        try:
            blob = json.dumps(idx)
            if "eyJ" in blob:
                start = blob.find("eyJ")
                token = blob[start:].split('"')[0].split("\\")[0]
                if token.count(".") >= 2:
                    candidates.append(token)
        except Exception:
            pass
        for c in candidates:
            if not c or c.lower() in {"none", "null"}:
                continue
            if c.lower().startswith("bearer "):
                return c
            if c.count(".") >= 2 or len(c) > 24:
                return f"Bearer {c}"
        return None

    async def _create_browser(self, session_secrets: dict[str, Any]) -> None:
        try:
            from playwright.async_api import async_playwright
        except Exception as exc:
            raise RuntimeError("Browser isolation requires playwright. Install with: pip install playwright") from exc
        self._pw = await async_playwright().start()
        self.browser = await self._pw.chromium.launch(headless=True)
        self.browser_context = await self.browser.new_context(extra_http_headers=session_secrets.get("static_headers") or {})
        cookies = session_secrets.get("cookies") or []
        if isinstance(cookies, list) and cookies:
            safe = []
            for c in cookies:
                if isinstance(c, dict) and c.get("name") and c.get("value"):
                    cc = dict(c)
                    if "expires" in cc and cc["expires"] is None:
                        cc.pop("expires", None)
                    safe.append(cc)
            if safe:
                await self.browser_context.add_cookies(safe)
        self.page = await self.browser_context.new_page()

    async def destroy(self) -> None:
        if self.browser_context:
            await self.browser_context.close()
        if self.browser:
            await self.browser.close()
        if getattr(self, "_pw", None):
            await self._pw.stop()
        if self.session:
            self.session.close()

    async def authenticate(self, credentials: dict[str, Any]) -> None:
        """Optionally refresh authentication from a captured safe auth recipe.

        Supported shapes are intentionally explicit and data-driven:
        {"request": {RequestSpec-like dict}} or {"chain": [{...}, {...}]}.
        This avoids hardcoded target-specific login logic while allowing a project
        owner to provide a fresh-auth sequence when sessions expire.
        """
        if not credentials:
            return None
        chain = credentials.get("chain") if isinstance(credentials, dict) else None
        if not chain and isinstance(credentials, dict) and credentials.get("request"):
            chain = [credentials.get("request")]
        if not chain:
            return None
        for item in chain:
            if not isinstance(item, dict):
                continue
            try:
                await self.execute_request(RequestSpec.from_dict(item))
            except Exception:
                # Fresh-auth failure should not crash verification; the replay will
                # fail naturally and be classified as uncertain/false positive.
                return None
        return None

    async def execute_request(self, request_spec: RequestSpec) -> ResponseRecord:
        if not self.network_enabled:
            return ResponseRecord(0, {}, "", 0.0, request_spec.url, request_spec.method, error="network_disabled")
        if self.allowed_hosts and not host_allowed(request_spec.url, self.allowed_hosts):
            return ResponseRecord(0, {}, "", 0.0, request_spec.url, request_spec.method, error="scope_violation")
        if self.mode == "browser" and self.page is not None:
            return await self._execute_browser(request_spec)
        return await asyncio.to_thread(self._execute_requests, request_spec)

    def _execute_requests(self, request_spec: RequestSpec) -> ResponseRecord:
        assert self.session is not None
        start = time.perf_counter()
        try:
            resp = self.session.request(
                request_spec.method,
                request_spec.url,
                headers=request_spec.headers or None,
                cookies=request_spec.cookies or None,
                params=request_spec.query or None,
                json=request_spec.json_body if request_spec.json_body is not None else None,
                data=request_spec.data if request_spec.data is not None else request_spec.raw_body,
                timeout=request_spec.timeout_seconds,
                allow_redirects=True,
            )
            duration = (time.perf_counter() - start) * 1000
            text = resp.text or ""
            return ResponseRecord(resp.status_code, dict(resp.headers), text, duration, str(resp.url), request_spec.method)
        except Exception as exc:
            duration = (time.perf_counter() - start) * 1000
            return ResponseRecord(0, {}, "", duration, request_spec.url, request_spec.method, error=str(exc))

    async def _execute_browser(self, request_spec: RequestSpec) -> ResponseRecord:
        start = time.perf_counter()
        try:
            if request_spec.method.upper() == "GET":
                resp = await self.page.goto(request_spec.url, timeout=int(request_spec.timeout_seconds * 1000))
                body = await self.page.content()
                status = resp.status if resp else 0
                headers = await resp.all_headers() if resp else {}
                duration = (time.perf_counter() - start) * 1000
                return ResponseRecord(status, dict(headers), body, duration, request_spec.url, request_spec.method)
            js = """
            async ({method, url, headers, body}) => {
                const r = await fetch(url, {method, headers, body});
                const text = await r.text();
                const h = {};
                for (const [k,v] of r.headers.entries()) h[k]=v;
                return {status:r.status, headers:h, text, url:r.url};
            }
            """
            body = None
            if request_spec.json_body is not None:
                body = json.dumps(request_spec.json_body)
                request_spec.headers.setdefault("Content-Type", "application/json")
            elif request_spec.raw_body is not None:
                body = request_spec.raw_body.decode() if isinstance(request_spec.raw_body, bytes) else str(request_spec.raw_body)
            data = await self.page.evaluate(js, {"method": request_spec.method, "url": request_spec.url, "headers": request_spec.headers, "body": body})
            duration = (time.perf_counter() - start) * 1000
            return ResponseRecord(int(data.get("status", 0)), dict(data.get("headers") or {}), str(data.get("text") or ""), duration, str(data.get("url") or request_spec.url), request_spec.method)
        except Exception as exc:
            duration = (time.perf_counter() - start) * 1000
            return ResponseRecord(0, {}, "", duration, request_spec.url, request_spec.method, error=str(exc))
