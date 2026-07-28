from __future__ import annotations

import asyncio
import json
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlencode, urljoin, urlparse, urlunparse

from playwright.async_api import Browser, BrowserContext, Page, Response, async_playwright

from .config import MapperConfig
from .durable import SQLiteFrontier
from .extractors import extract_page_surface, extract_paths_from_js, should_keep_resource
from .graph import DirectedTargetGraph
from .graphql import INTROSPECTION_QUERY, looks_like_graphql, operations_from_schema
from .models import CapturedEndpoint, ParamSpec, PayloadSchema, SessionState
from .normalizer import normalize_url
from .frontier_policy import classify_url, frontier_decision, identity_for, is_auth_boundary, is_same_semantic_node
from .schema_infer import form_body_schema, headers_schema, json_body_schema, merge_schemas, query_schema
from .scope_discovery import ScopeDiscovery

PRIORITY_TERMS = ("admin", "manage", "console", "security", "billing", "checkout", "payment", "invoice", "graphql", "settings", "permission", "role")


@dataclass(slots=True)
class CrawlTask:
    id: int
    url: str
    visit_key: str
    depth: int
    source_node_id: str | None = None
    reason: str = "seed"


class PatternBudget:
    def __init__(self, max_tasks: int, max_seconds: int):
        self.max_tasks = max_tasks
        self.max_seconds = max_seconds
        self.counts: dict[str, int] = {}
        self.started: dict[str, float] = {}

    def allow(self, pattern: str, priority: bool = False) -> bool:
        if priority:
            return True
        now = time.time()
        self.started.setdefault(pattern, now)
        if self.counts.get(pattern, 0) >= self.max_tasks:
            return False
        if now - self.started[pattern] > self.max_seconds:
            return False
        self.counts[pattern] = self.counts.get(pattern, 0) + 1
        return True


class DirectedCrawler:
    def __init__(self, config: MapperConfig, session_state: SessionState, log=print) -> None:
        self.config = config
        self.session_state = session_state
        self.log = log
        out = Path(config.output_dir)
        self.frontier = SQLiteFrontier(out / "frontier.sqlite3")
        self.graph = DirectedTargetGraph(session_state, checkpoint_path=out / "graph_checkpoint.sqlite3")
        self.visited_pages: set[str] = set()
        self._page_budget_lock = asyncio.Lock()
        self._pages_taken = 0
        self._graphql_seen: set[str] = set()
        self.scope = ScopeDiscovery(config)
        self.template_counts: dict[str, int] = {}
        self.pattern_budget = PatternBudget(config.max_tasks_per_pattern, config.max_seconds_per_pattern)

    async def run(self) -> DirectedTargetGraph:
        self.config.validate()
        if self.config.resume:
            self.frontier.recover()
        await self._seed_frontier()
        if self.config.crawl_browser_mode == "attached":
            await self._run_attached_browser()
        else:
            await self._run_isolated_browser()
        return self.graph

    async def _run_isolated_browser(self) -> None:
        async with async_playwright() as pw:
            browser = await pw.chromium.launch(headless=self.config.headless)
            workers = [asyncio.create_task(self._worker(browser, i)) for i in range(self.config.workers)]
            await asyncio.gather(*workers, return_exceptions=True)
            await browser.close()

    async def _run_attached_browser(self) -> None:
        """Crawl inside the same visible Chrome profile used for manual login.

        This avoids the old bug where Stage 1 snapshots cookies/storage, creates
        a separate headless browser, then gets redirected back to /login because
        the real session state depends on browser profile details, IndexedDB,
        service workers, MFA trust, or same-profile state that cannot be copied
        perfectly.
        """
        self.log(f"[ATTACHED-CRAWL] Reusing visible Chrome via CDP: {self.config.chrome_debug_url}")
        async with async_playwright() as pw:
            browser = await pw.chromium.connect_over_cdp(self.config.chrome_debug_url)
            context = await self._pick_attached_context(browser)
            if context is None:
                raise RuntimeError("No Chrome context found via CDP for attached crawl")
            context.set_default_navigation_timeout(self.config.navigation_timeout_ms)
            context.set_default_timeout(self.config.navigation_timeout_ms)
            pages: list[Page] = []
            for _ in range(max(1, self.config.workers)):
                pg = await context.new_page()
                pages.append(pg)
            workers = [asyncio.create_task(self._worker_page(pg, i, close_page=True)) for i, pg in enumerate(pages)]
            await asyncio.gather(*workers, return_exceptions=True)
            # Do not close the connected browser/context: it is the operator's Chrome.

    async def _pick_attached_context(self, browser: Browser) -> BrowserContext | None:
        preferred_page: Page | None = None
        fallback_context: BrowserContext | None = None
        for ctx in browser.contexts:
            fallback_context = fallback_context or ctx
            for page in ctx.pages:
                try:
                    if self.config.is_allowed_url(page.url):
                        preferred_page = page
                except Exception:
                    continue
        if preferred_page is not None:
            return preferred_page.context
        return fallback_context

    async def _seed_frontier(self) -> None:
        root_id = self.graph.add_node(self.config.target_url, method="GET", kind="page", evidence="seed:target_url", validation_status="unconfirmed")
        self._enqueue_sync(self.config.target_url, 0, root_id, "seed")
        for ep in self.session_state.captured_endpoints:
            if not self.config.is_allowed_url(ep.url) or not should_keep_resource(ep.url, self.config, ep.content_type):
                continue
            schema = self._schema_for_endpoint(ep)
            kind = "graphql" if looks_like_graphql(ep.url, ep.content_type, ep.post_data) else "api"
            nid = self.graph.add_node(ep.url, method=ep.method, kind=kind, content_type=ep.content_type, payload_schema=schema, status_code=ep.status, evidence="seed:captured_auth_endpoint", validation_status="confirmed" if ep.status is not None else "unconfirmed", metadata={"source_page_url": ep.source_page_url})
            self.graph.add_edge(root_id, nid, ep.method, "seed", action="captured during manual auth", payload_schema=schema, metadata={"source_page_url": ep.source_page_url})
            if ep.method.upper() == "GET" and self.config.crawl_captured_endpoints:
                self._enqueue_sync(ep.url, 1, root_id, "seed")

    async def _worker(self, browser: Browser, worker_id: int) -> None:
        context = await self._new_context(browser)
        page = await context.new_page()
        await self._worker_page(page, worker_id, close_page=False)
        await context.close()

    async def _worker_page(self, page: Page, worker_id: int, close_page: bool = False) -> None:
        self._wire_page_network(page)
        idle_rounds = 0
        while True:
            raw = self.frontier.next()
            if raw is None:
                idle_rounds += 1
                if idle_rounds > 10:
                    break
                await asyncio.sleep(0.25)
                continue
            idle_rounds = 0
            task = CrawlTask(id=raw["id"], url=raw["url"], visit_key=raw["visit_key"], depth=raw["depth"], source_node_id=raw.get("parent_id"), reason=raw.get("reason") or "seed")
            try:
                await self._process_task(page, task, worker_id)
                self.frontier.complete(task.id, task.visit_key)
            except Exception as exc:
                self.frontier.fail(task.id, type(exc).__name__ + ": " + str(exc))
                self.log(f"[WORKER:{worker_id}] task failed {task.url}: {exc}")
        if close_page:
            try:
                await page.close()
            except Exception:
                pass

    async def _new_context(self, browser: Browser) -> BrowserContext:
        context = await browser.new_context(ignore_https_errors=False)
        if self.session_state.cookies:
            cookies = [self._playwright_cookie(c) for c in self.session_state.cookies]
            cookies = [c for c in cookies if c]
            if cookies:
                await context.add_cookies(cookies)
        headers = {k: v for k, v in self.session_state.static_headers.items() if k.lower() not in {"cookie"}}
        if headers:
            await context.set_extra_http_headers(headers)
        init_payload = json.dumps({
            "origin": self.session_state.target_origin,
            "localStorage": self.session_state.local_storage,
            "sessionStorage": self.session_state.session_storage,
            "indexedDB": self.session_state.indexed_db,
        })
        await context.add_init_script(
            f"""
            (() => {{
              const payload = {init_payload};
              if (location.origin === payload.origin) {{
                for (const [k, v] of Object.entries(payload.localStorage || {{}})) localStorage.setItem(k, v);
                for (const [k, v] of Object.entries(payload.sessionStorage || {{}})) sessionStorage.setItem(k, v);
                window.__ALISX_INDEXED_DB_SNAPSHOT__ = payload.indexedDB || {{}};
              }}
            }})();
            """
        )
        context.set_default_navigation_timeout(self.config.navigation_timeout_ms)
        context.set_default_timeout(self.config.navigation_timeout_ms)
        return context

    def _playwright_cookie(self, c: dict[str, Any]) -> dict[str, Any] | None:
        name = c.get("name")
        value = c.get("value")
        if not name or value is None:
            return None
        out = {
            "name": str(name),
            "value": str(value),
            "domain": str(c.get("domain") or urlparse(self.config.target_url).hostname or ""),
            "path": str(c.get("path") or "/"),
            "httpOnly": bool(c.get("httpOnly", c.get("http_only", False))),
            "secure": bool(c.get("secure", self.config.target_url.startswith("https"))),
            "sameSite": c.get("sameSite") if c.get("sameSite") in {"Strict", "Lax", "None"} else "Lax",
        }
        expires = c.get("expires")
        if isinstance(expires, (int, float)) and expires > 0:
            out["expires"] = expires
        return out

    def _wire_page_network(self, page: Page) -> None:
        async def on_response(response: Response) -> None:
            try:
                req = response.request
                url = response.url
                if not self.config.is_allowed_url(url):
                    self.scope.observe_url(url, "network-response", page.url)
                    self.scope.observe_headers(response.headers, page.url)
                    return
                self.scope.observe_headers(response.headers, url)
                content_type = response.headers.get("content-type") or ""
                if not should_keep_resource(url, self.config, content_type):
                    return
                post_data = req.post_data
                schema = self._schema_for_values(url, req.method, req.headers, post_data, content_type)
                kind = "graphql" if looks_like_graphql(url, content_type, post_data) else ("page" if "text/html" in content_type else "api")
                nid = self.graph.add_node(url, method=req.method, kind=kind, content_type=content_type, payload_schema=schema, status_code=response.status, evidence=f"network:{page.url}", validation_status="confirmed", metadata={"source_page_url": page.url})
                source = self.graph.add_node(page.url, method="GET", kind="page", evidence="network-source-page", validation_status="confirmed")
                self.graph.add_edge(source, nid, req.method, "ajax", action="browser network event", payload_schema=schema, metadata={"source_page_url": page.url})
                if kind == "graphql" and self.config.include_graphql_introspection:
                    await self._try_graphql_introspection(page.context, url, source)
            except Exception as exc:
                self.log(f"[NETWORK] response handler failed: {exc}")
        page.on("response", lambda response: asyncio.create_task(on_response(response)))

    async def _process_task(self, page: Page, task: CrawlTask, worker_id: int) -> None:
        if task.depth > self.config.max_depth or not self.config.is_allowed_url(task.url):
            return
        norm = task.visit_key
        async with self._page_budget_lock:
            if norm in self.visited_pages or self._pages_taken >= self.config.max_pages:
                return
            self.visited_pages.add(norm)
            self._pages_taken += 1
        self.log(f"[CRAWL:{worker_id}] depth={task.depth} {task.url}")
        response = await page.goto(task.url, wait_until="domcontentloaded")
        try:
            await page.wait_for_load_state("networkidle", timeout=min(self.config.navigation_timeout_ms, 8000))
        except Exception:
            pass
        status = response.status if response else None
        content_type = response.headers.get("content-type") if response else None
        final_url = page.url or task.url
        final_role = classify_url(final_url, content_type)
        requested_role = classify_url(task.url, content_type)
        kind = "asset" if final_role in {"js_bundle", "static_asset"} else ("graphql" if final_role == "graphql_endpoint" else ("api" if final_role == "api_endpoint" else "page"))

        requested_id = self.graph.add_node(task.url, method="GET", kind="page", evidence=f"crawl:requested depth={task.depth}", validation_status="unconfirmed", metadata={"node_role": requested_role})
        page_id = self.graph.add_node(final_url, method="GET", kind=kind, content_type=content_type, status_code=status, evidence=f"crawl:final depth={task.depth}", validation_status="confirmed" if status is not None else "failed", metadata={"node_role": final_role, "requested_url": task.url})
        if not is_same_semantic_node(final_url, task.url, content_type=content_type, method="GET", kind="page"):
            reason = "redirect"
            action = "auth_redirect" if is_auth_boundary(final_url, content_type) else "redirect"
            self.graph.add_edge(requested_id, page_id, "GET", reason, action=action, metadata={"requested_url": task.url, "final_url": final_url, "final_role": final_role})
            if is_auth_boundary(final_url, content_type) and not is_auth_boundary(task.url):
                self.log(f"[AUTH-REDIRECT:{worker_id}] {task.url} -> {final_url} ; recorded as boundary, not expanding login surface")
                return

        if task.source_node_id:
            edge_reason = task.reason if task.reason in {"link", "seed", "js_path", "interaction"} else "link"
            self.graph.add_edge(task.source_node_id, page_id, "GET", edge_reason, metadata={"final_url": final_url, "node_role": final_role})  # type: ignore[arg-type]

        if is_auth_boundary(final_url, content_type):
            self.log(f"[AUTH-BOUNDARY:{worker_id}] {final_url} ; saved in graph, not expanded")
            return

        await self._extract_and_enqueue_surface(page, task, page_id)
        if self.config.infinite_scroll:
            await self._handle_infinite_scroll(page, task, page_id)
        if self.config.interaction_mode != "disabled":
            surface = await extract_page_surface(page, self.config)
            await self._safe_interactions(page, surface.safe_selectors, page_id, task.depth)
        if self.config.crawl_delay_ms:
            await asyncio.sleep(self.config.crawl_delay_ms / 1000)

    async def _extract_and_enqueue_surface(self, page: Page, task: CrawlTask, page_id: str) -> None:
        surface = await extract_page_surface(page, self.config)
        current_url = page.url or task.url
        html = await page.content()
        for js_path in extract_paths_from_js(html, current_url):
            surface.js_paths.append(js_path)
        for link in surface.links:
            self.scope.observe_url(link, "dom-link", current_url)
            if not self.config.is_allowed_url(link):
                continue
            role = classify_url(link)
            target_id = self.graph.add_node(link, method="GET", kind="page", evidence="dom-link", validation_status="unconfirmed", metadata={"node_role": role})
            self.graph.add_edge(page_id, target_id, "GET", "link", action="href", metadata={"node_role": role})
            self._enqueue_sync(link, task.depth + 1, page_id, "link")
        for form in surface.forms:
            self.scope.observe_url(form.action, "dom-form-action", task.url)
            if not self.config.is_allowed_url(form.action):
                continue
            schema = PayloadSchema(content_type=form.enctype)
            for field in form.fields:
                name = str(field.get("name") or "")
                if not name:
                    continue
                schema.params.append(ParamSpec(name=name, location="body" if form.method != "GET" else "query", type=str(field.get("type") or "String"), required=bool(field.get("required", False)), examples=[], source="dom_form"))
            role = classify_url(form.action, form.enctype)
            form_id = self.graph.add_node(form.action, method=form.method, kind="form", content_type=form.enctype, payload_schema=schema, evidence="dom-form", validation_status="unconfirmed", metadata={"source_page_url": current_url, "node_role": role})
            self.graph.add_edge(page_id, form_id, form.method, "form", action="form discovered, not submitted", payload_schema=schema, metadata={"source_page_url": current_url, "node_role": role})
            if form.method.upper() == "GET":
                self._enqueue_sync(form.action, task.depth + 1, page_id, "form")
        for js_url in surface.js_paths:
            self.scope.observe_url(js_url, "js-path-regex", task.url)
            if self.config.is_allowed_url(js_url):
                method = "POST" if "/graphql" in urlparse(js_url).path.lower() else "GET"
                role = classify_url(js_url)
                target_id = self.graph.add_node(js_url, method=method, kind="graphql" if "/graphql" in urlparse(js_url).path.lower() else "api", evidence="js-path-regex", validation_status="unconfirmed", metadata={"source_page_url": current_url, "node_role": role})
                self.graph.add_edge(page_id, target_id, method, "js_path", action="static JS/HTML path extraction", metadata={"source_page_url": current_url, "node_role": role})
                # JS-discovered app routes are graph candidates. They enter frontier only
                # through the same graph-aware policy and budget, not blindly.
                if method == "GET":
                    self._enqueue_sync(js_url, task.depth + 1, page_id, "js_path")

    async def _handle_infinite_scroll(self, page: Page, task: CrawlTask, page_id: str) -> None:
        previous_count = -1
        stable_rounds = 0
        for i in range(max(0, self.config.max_scroll_iterations)):
            try:
                count = await page.evaluate("() => document.querySelectorAll('a[href],form,button,[role=button]').length")
                if count == previous_count:
                    stable_rounds += 1
                    if stable_rounds >= 2:
                        break
                previous_count = count
                await page.evaluate("() => window.scrollTo(0, document.body.scrollHeight)")
                await page.wait_for_timeout(900)
                await self._extract_and_enqueue_surface(page, task, page_id)
            except Exception:
                break
        if previous_count >= 0:
            node = self.graph.nodes.get(page_id)
            if node:
                node.metadata["infinite_scroll_sampled_iterations"] = min(self.config.max_scroll_iterations, max(0, i + 1))

    async def _safe_interactions(self, page: Page, selectors: list[str], page_id: str, depth: int) -> None:
        if not selectors:
            return
        limit = self.config.max_clicks_per_page if self.config.interaction_mode == "safe" else min(self.config.max_clicks_per_page * 2, 80)
        for selector in selectors[:limit]:
            try:
                before = page.url
                await page.locator(selector).first.click(timeout=1500, trial=False)
                await page.wait_for_timeout(250)
                after = page.url
                if after != before and self.config.is_allowed_url(after):
                    target_id = self.graph.add_node(after, method="GET", kind="page", evidence="safe-click-navigation", validation_status="unconfirmed")
                    self.graph.add_edge(page_id, target_id, "GET", "interaction", action=f"click:{selector}")
                    self._enqueue_sync(after, depth + 1, page_id, "interaction")
            except Exception:
                continue

    def _host_has_keyword(self, url: str, keywords: list[str]) -> bool:
        try:
            host = (urlparse(url).hostname or "").lower()
        except Exception:
            return False
        for raw in keywords:
            kw = (raw or "").lower().strip()
            if kw and kw in host:
                return True
        return False

    def _looks_like_api_path(self, url: str) -> bool:
        try:
            path = (urlparse(url).path or "").lower()
        except Exception:
            return False
        return any(token in path for token in ("/api/", "/rest/", "/graphql", "/ajax/", "/rpc/", "/v1/", "/v2/", "/v3/"))

    def _path_has_keyword(self, url: str, keywords: list[str]) -> bool:
        try:
            path = (urlparse(url).path or "").lower()
        except Exception:
            return False
        for raw in keywords:
            kw = (raw or "").lower().strip()
            if kw and kw in path:
                return True
        return False

    def _looks_like_article_page(self, url: str) -> bool:
        try:
            path = (urlparse(url).path or "").lower()
        except Exception:
            return False
        import re
        if re.search(r"~a[0-9a-f]{6,}(?:/|$)", path):
            return True
        if re.search(r"/[0-9]{6,}(?:$|[/?#])", path):
            return True
        return self._path_has_keyword(url, self.config.content_path_keywords)

    def _env_crawl_gate(self, url: str, reason: str, role: str) -> tuple[bool, str]:
        """Final Stage-1 browser navigation gate.

        This is .env controlled.  It does not hide graph evidence:
        nodes/edges are still stored before enqueue.  It only decides whether
        Stage 1 should waste a browser page.goto() on this surface.
        """
        if role in {"auth_gateway", "auth_keepalive", "logout"} and not self.config.crawl_auth_boundaries_as_pages:
            return False, "auth boundary graph-only"
        if role == "static_asset" and not self.config.crawl_static_assets_as_pages:
            return False, "static asset graph-only"
        if role == "js_bundle" and not self.config.crawl_js_bundles_as_pages:
            return False, "js bundle graph-only"
        if role == "graphql_endpoint" and not self.config.crawl_graphql_endpoints_as_pages:
            return False, "graphql endpoint graph-only"
        if role == "api_endpoint" and not self.config.crawl_api_endpoints_as_pages:
            return False, "api endpoint graph-only"
        if self._looks_like_api_path(url) and not self.config.crawl_api_endpoints_as_pages:
            return False, "api-like path graph-only"
        if self._host_has_keyword(url, self.config.assetlike_host_keywords) and not self.config.crawl_assetlike_hosts_as_pages:
            return False, "asset/adtech host graph-only"
        if self._host_has_keyword(url, self.config.authlike_host_keywords) and not self.config.crawl_authlike_hosts_as_pages:
            return False, "auth-like host graph-only"
        if self._looks_like_article_page(url) and not self._path_has_keyword(url, self.config.security_path_keywords) and not self.config.crawl_content_pages_as_pages:
            return False, "content/article page graph-only"
        return True, "crawl allowed by env"

    def _priority(self, url: str, reason: str) -> int:
        text = url.lower()
        decision = frontier_decision(url, reason)
        p = 100 + decision.priority_delta
        if reason in {"seed", "ajax", "graphql_introspection"}: p -= 30
        if any(term in text for term in PRIORITY_TERMS): p -= 25
        if "/api" in text or "/graphql" in text: p -= 15
        return max(0, p)

    def _pattern(self, url: str) -> str:
        return identity_for(url, method="GET", kind="page").canonical_template

    def _enqueue_sync(self, url: str, depth: int, source: str | None, reason: str) -> bool:
        if depth > self.config.max_depth:
            return False
        if not self.config.is_allowed_url(url):
            self.scope.observe_url(url, f"enqueue:{reason}", None)
            return False
        decision = frontier_decision(url, reason)
        if not decision.enqueue:
            return False
        gate_ok, gate_reason = self._env_crawl_gate(decision.canonical_url, reason, decision.role)
        if not gate_ok:
            if self.config.log_crawl_skips:
                self.log(f"[GRAPH-ONLY:{decision.role}] {gate_reason}: {decision.canonical_url}")
            return False
        pattern = self._pattern(decision.canonical_url)
        priority = any(term in url.lower() for term in PRIORITY_TERMS) and decision.role not in {"auth_gateway", "auth_keepalive", "logout"}
        if not self.pattern_budget.allow(pattern, priority=priority):
            return False
        cnt = self.template_counts.get(pattern, 0)
        if cnt >= self.config.max_pages_per_template and not priority:
            return False
        # Canonical graph traversal: one semantic vertex is crawled at most once.
        # Repeated raw URL variants add graph evidence/edges, not new crawl tasks.
        self.template_counts[pattern] = cnt + 1
        key = decision.visit_key
        if self.frontier.is_visited(key):
            return False
        return self.frontier.add(decision.canonical_url, key, depth, source, reason, self._priority(decision.canonical_url, reason))

    def _schema_for_endpoint(self, ep: CapturedEndpoint) -> PayloadSchema:
        return self._schema_for_values(ep.url, ep.method, ep.request_headers, ep.post_data, ep.content_type)

    def _schema_for_values(self, url: str, method: str, headers: dict[str, str], post_data: str | None, content_type: str | None) -> PayloadSchema:
        query = query_schema(url)
        head = headers_schema(headers)
        body = PayloadSchema(content_type=content_type)
        ct = (content_type or headers.get("content-type") or headers.get("Content-Type") or "").lower()
        if method.upper() in {"POST", "PUT", "PATCH", "DELETE"}:
            if "json" in ct or (post_data and post_data.strip().startswith(("{", "["))):
                body = json_body_schema(post_data, content_type=content_type or "application/json")
            elif "form" in ct or (post_data and "=" in post_data):
                body = form_body_schema(post_data, content_type=content_type or "application/x-www-form-urlencoded")
            else:
                body = PayloadSchema(content_type=content_type, raw_examples=[post_data[:1000]] if post_data else [], requires_body_discovery=not bool(post_data))
        return merge_schemas(query, head, body)

    async def _try_graphql_introspection(self, context: BrowserContext, url: str, source_node_id: str) -> None:
        key = urlparse(url)._replace(query="").geturl()
        if key in self._graphql_seen or not self.config.is_allowed_url(key):
            return
        self._graphql_seen.add(key)
        try:
            resp = await context.request.post(key, data=json.dumps({"query": INTROSPECTION_QUERY}), headers={"content-type": "application/json", "accept": "application/json"}, timeout=self.config.navigation_timeout_ms)
            if not resp.ok:
                return
            data = await resp.json()
            for op in operations_from_schema(data):
                schema = PayloadSchema(content_type="application/json")
                for arg in op.args:
                    schema.params.append(ParamSpec(name=arg.name, location="body", type=arg.type, required="unknown", examples=[], source="graphql_introspection"))
                nid = self.graph.add_node(key, method="POST", kind="graphql", content_type="application/json", payload_schema=schema, status_code=resp.status, evidence="graphql:introspection", graphql_operation=f"{op.operation_type}:{op.name}", validation_status="confirmed")
                self.graph.add_edge(source_node_id, nid, "POST", "graphql_introspection", action=f"{op.operation_type}:{op.name}", payload_schema=schema)
        except Exception as exc:
            self.log(f"[GRAPHQL] introspection failed for {key}: {exc}")
