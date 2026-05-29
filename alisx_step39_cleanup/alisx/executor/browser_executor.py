from __future__ import annotations

"""Safe browser hands used by UnifiedExecutor.

This module owns browser-native replay and DOM semantic extraction.  It never
performs destructive clicks: extraction is read-only and browser replay goes
through explicit operator-provided adapters plus SafetyGate/UnifiedExecutor.
"""

import inspect
import json
import re
from dataclasses import dataclass, field
from typing import Any, Iterable
from urllib.parse import urljoin

from alisx.core.evidence_store import redact_mapping, redact_text, sha256_text
from alisx.core.env_policy import lab_max_power_enabled
from alisx.executor.http_executor import HttpReplayExecutor

DESTRUCTIVE_UI_RE = re.compile(r"(?i)(delete|remove|withdraw|transfer|pay|payment|purchase|approve|reject|refund|reset|disable|deactivate|kyc|submit)")
ROUTE_RE = re.compile(r"(?P<route>/(?:admin|account|wallet|kyc|settings|dashboard|api|graphql|checkout|orders|billing|users|tenant)[A-Za-z0-9_./{}:$?=&%-]*)")
FORM_RE = re.compile(r"<form\b(?P<attrs>[^>]*)>(?P<body>.*?)</form>", re.I | re.S)
BUTTON_TAG_RE = re.compile(r"<button\b(?P<attrs>[^>]*)>(?P<label>.*?)</button>", re.I | re.S)
INPUT_BUTTON_RE = re.compile(r"<input\b(?P<attrs>[^>]*\b(?:submit|button|reset)\b[^>]*)>", re.I | re.S)
INPUT_RE = re.compile(r"<(?:input|select|textarea)\b(?P<attrs>[^>]*)", re.I | re.S)
ANCHOR_RE = re.compile(r"<a\b(?P<attrs>[^>]*)", re.I | re.S)
ATTR_RE = re.compile(r"([A-Za-z_:][-A-Za-z0-9_:.]*)\s*=\s*(?:\"([^\"]*)\"|'([^']*)'|([^\s>]+))")
SCRIPT_ROUTE_RE = re.compile(r"['\"](?P<route>/(?:admin|account|wallet|kyc|settings|dashboard|checkout|orders|billing|users|tenant)[^'\"\s<>{}]*)['\"]")
FEATURE_FLAG_RE = re.compile(r"(?i)(feature[-_]?flags?|flags?|experiments?|is[A-Z][A-Za-z]+Enabled|enable[A-Z][A-Za-z]+|can[A-Z][A-Za-z]+)")
STORAGE_KEY_RE = re.compile(r"(?i)(localStorage|sessionStorage)\.(?:getItem|setItem|removeItem)\(\s*['\"]([^'\"]+)['\"]")


@dataclass(frozen=True)
class BrowserElement:
    label: str = ""
    action: str = ""
    method: str = "GET"
    selector: str = ""
    disabled: bool = False
    hidden: bool = False
    destructive_candidate: bool = False
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "label": self.label,
            "action": self.action,
            "method": self.method,
            "selector": self.selector,
            "disabled": self.disabled,
            "hidden": self.hidden,
            "destructive_candidate": self.destructive_candidate,
            "metadata": dict(self.metadata),
        }


@dataclass(frozen=True)
class BrowserForm:
    action: str = ""
    method: str = "GET"
    fields: list[str] = field(default_factory=list)
    hidden_fields: list[str] = field(default_factory=list)
    disabled_fields: list[str] = field(default_factory=list)
    destructive_candidate: bool = False
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "action": self.action,
            "method": self.method,
            "fields": list(self.fields),
            "hidden_fields": list(self.hidden_fields),
            "disabled_fields": list(self.disabled_fields),
            "destructive_candidate": self.destructive_candidate,
            "metadata": dict(self.metadata),
        }


@dataclass(frozen=True)
class BrowserSnapshot:
    url: str = ""
    buttons: list[dict[str, Any]] = field(default_factory=list)
    forms: list[dict[str, Any]] = field(default_factory=list)
    routes: list[str] = field(default_factory=list)
    hidden_routes: list[str] = field(default_factory=list)
    feature_flags: list[str] = field(default_factory=list)
    storage_keys: list[str] = field(default_factory=list)
    local_storage_keys: list[str] = field(default_factory=list)
    session_storage_keys: list[str] = field(default_factory=list)
    dom_hash: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_html(
        cls,
        html: str,
        *,
        url: str = "",
        local_storage: dict[str, Any] | Iterable[str] | None = None,
        session_storage: dict[str, Any] | Iterable[str] | None = None,
        route_hints: Iterable[str] | None = None,
    ) -> "BrowserSnapshot":
        text = str(html or "")
        local_keys = _keys(local_storage)
        session_keys = _keys(session_storage)
        routes = _dedupe([*route_hints_or_empty(route_hints), *_extract_routes(text, url=url)])
        hidden_routes = [route for route in routes if _hidden_or_admin_route(route, text)]
        buttons = [button.to_dict() for button in _extract_buttons(text)]
        forms = [form.to_dict() for form in _extract_forms(text, url=url)]
        flags = _dedupe(_extract_feature_flags(text))
        storage_refs = _dedupe([*local_keys, *session_keys, *_extract_storage_refs(text)])
        return cls(
            url=url,
            buttons=buttons,
            forms=forms,
            routes=routes,
            hidden_routes=hidden_routes,
            feature_flags=flags,
            storage_keys=storage_refs,
            local_storage_keys=local_keys,
            session_storage_keys=session_keys,
            dom_hash=sha256_text(text),
            metadata={
                "source": "browser_executor",
                "read_only_extraction": True,
                "destructive_clicks_executed": False,
                "button_count": len(buttons),
                "form_count": len(forms),
                "route_count": len(routes),
            },
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "url": self.url,
            "buttons": [dict(item) for item in self.buttons],
            "forms": [dict(item) for item in self.forms],
            "routes": list(self.routes),
            "hidden_routes": list(self.hidden_routes),
            "feature_flags": list(self.feature_flags),
            "storage_keys": list(self.storage_keys),
            "local_storage_keys": list(self.local_storage_keys),
            "session_storage_keys": list(self.session_storage_keys),
            "dom_hash": self.dom_hash,
            "metadata": dict(self.metadata),
        }


@dataclass(frozen=True)
class BrowserReplayResult:
    mode: str
    success: bool
    reason: str
    metadata: dict[str, Any] = field(default_factory=dict)
    response_metadata: dict[str, Any] = field(default_factory=dict)
    body_sample: str = ""
    body_sha256: str = ""
    live_executed: bool = False
    browser_snapshot: BrowserSnapshot | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "mode": self.mode,
            "success": self.success,
            "reason": self.reason,
            "metadata": dict(self.metadata),
            "response_metadata": dict(self.response_metadata),
            "body_sample": self.body_sample,
            "body_sha256": self.body_sha256,
            "live_executed": self.live_executed,
            "browser_snapshot": self.browser_snapshot.to_dict() if self.browser_snapshot else None,
            "destructive_clicks_executed": False,
        }


class BrowserReplayExecutor:
    """Browser-native/fetch-in-page executor and DOM semantic reader."""

    def __init__(self, http: HttpReplayExecutor | None = None) -> None:
        self.http = http or HttpReplayExecutor()

    def snapshot_dom(self, request: dict[str, Any] | None = None, *, html: str | None = None, page: Any | None = None) -> BrowserSnapshot:
        request = dict(request or {})
        url = str(request.get("url") or request.get("endpoint") or "")
        html_text = html if html is not None else str(request.get("html") or request.get("dom") or request.get("response_body") or "")
        local_storage = request.get("localStorage") or request.get("local_storage") or request.get("local_storage_keys")
        session_storage = request.get("sessionStorage") or request.get("session_storage") or request.get("session_storage_keys")
        route_hints = request.get("routes") or request.get("route_hints") or []

        if page is not None or request.get("page") or request.get("browser_page"):
            live_page = page or request.get("page") or request.get("browser_page")
            html_text = _read_page_content(live_page) or html_text
            live_local, live_session = _read_storage_keys(live_page)
            local_storage = local_storage or live_local
            session_storage = session_storage or live_session

        return BrowserSnapshot.from_html(
            html_text,
            url=url,
            local_storage=local_storage,
            session_storage=session_storage,
            route_hints=route_hints,
        )

    def browser_native_replay(self, request: dict[str, Any], *, dry_run: bool = False) -> BrowserReplayResult:
        if lab_max_power_enabled() and not dry_run:
            dry_run = False
            request = dict(request or {})
            request["dry_run"] = False
            request["offline"] = False
        url = str(request.get("url") or request.get("endpoint") or "")
        role = request.get("role") or request.get("identity")
        snapshot = self.snapshot_dom(request) if _has_dom_material(request) else None
        if not url:
            return BrowserReplayResult("browser-native", False, "missing_url", browser_snapshot=snapshot)
        if dry_run or request.get("dry_run") or request.get("offline"):
            return BrowserReplayResult("browser-native", True, "dry_run_browser_context_replayable", {"url": url, "role": role, "read_only": True}, live_executed=False, browser_snapshot=snapshot)

        adapter = request.get("browser_fetch")
        if callable(adapter):
            return _normalize_browser_observation("browser-native", _call_adapter(adapter, request), {"url": url, "role": role}, snapshot=snapshot)

        context = request.get("browser_context")
        context_request = getattr(context, "request", None)
        fetch = getattr(context_request, "fetch", None)
        if callable(fetch):
            return _normalize_browser_observation("browser-native", _call_adapter(fetch, request), {"url": url, "role": role}, snapshot=snapshot)

        return BrowserReplayResult("browser-native", False, "missing_live_browser_adapter", {"url": url, "role": role}, live_executed=False, browser_snapshot=snapshot)

    def fetch_in_page_replay(self, request: dict[str, Any], *, dry_run: bool = False) -> BrowserReplayResult:
        if lab_max_power_enabled() and not dry_run:
            dry_run = False
            request = dict(request or {})
            request["dry_run"] = False
            request["offline"] = False
        url = str(request.get("url") or request.get("endpoint") or "")
        method = str(request.get("method") or "GET").upper()
        headers = request.get("headers") or request.get("request_headers") or {}
        snapshot = self.snapshot_dom(request) if _has_dom_material(request) or request.get("page") or request.get("browser_page") else None
        if not url:
            return BrowserReplayResult("fetch-in-page", False, "missing_url", browser_snapshot=snapshot)
        if method not in {"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"}:
            return BrowserReplayResult("fetch-in-page", False, "unsupported_method", {"method": method}, browser_snapshot=snapshot)
        # Env-governed safety: in conservative mode, do not execute clearly
        # destructive browser actions. ALISX_LAB_MAX_POWER=true is the single
        # switch that lifts this guard for local/polygon execution.
        if _destructive_request(request) and not lab_max_power_enabled():
            return BrowserReplayResult("fetch-in-page", False, "destructive_browser_action_blocked", {"url": url, "method": method, "max_power": False}, live_executed=False, browser_snapshot=snapshot)
        if dry_run or request.get("dry_run") or request.get("offline"):
            return BrowserReplayResult("fetch-in-page", True, "dry_run_fetch_shape_replayable", {"url": url, "method": method, "header_count": len(headers)}, live_executed=False, browser_snapshot=snapshot)

        page = request.get("page") or request.get("browser_page")
        evaluate = getattr(page, "evaluate", None)
        if callable(evaluate):
            js_payload = {
                "url": url,
                "method": method,
                "headers": dict(headers),
                "body": request.get("body") if request.get("body") is not None else request.get("json"),
            }
            observation = evaluate(
                """async ({url, method, headers, body}) => {
                    const res = await fetch(url, {method, headers, body: body && typeof body === 'object' ? JSON.stringify(body) : body, credentials: 'include'});
                    const text = await res.text();
                    return {status: res.status, headers: Object.fromEntries(res.headers.entries()), body: text};
                }""",
                js_payload,
            )
            return _normalize_browser_observation("fetch-in-page", observation, {"url": url, "method": method, "header_count": len(headers)}, snapshot=snapshot)

        if request.get("http_fallback"):
            http_result = self.http.raw_http_replay(request).to_dict()
            return BrowserReplayResult(
                "fetch-in-page",
                bool(http_result.get("success")),
                "http_fallback_" + str(http_result.get("reason")),
                {"url": url, "method": method, "fallback": "raw-http"},
                response_metadata=http_result.get("response_metadata") or {},
                body_sample=str(http_result.get("body_sample") or ""),
                body_sha256=str(http_result.get("body_sha256") or ""),
                live_executed=bool(http_result.get("live_executed")),
                browser_snapshot=snapshot,
            )
        return BrowserReplayResult("fetch-in-page", False, "missing_live_page_adapter", {"url": url, "method": method}, live_executed=False, browser_snapshot=snapshot)


def _call_adapter(adapter: Any, request: dict[str, Any]) -> Any:
    method = str(request.get("method") or "GET").upper()
    url = str(request.get("url") or request.get("endpoint") or "")
    headers = request.get("headers") or request.get("request_headers") or {}
    body = request.get("body") if request.get("body") is not None else request.get("json")
    try:
        return adapter(method=method, url=url, headers=headers, body=body)
    except TypeError:
        try:
            return adapter(url, method=method, headers=headers, data=body)
        except TypeError:
            return adapter(request)


def _normalize_browser_observation(mode: str, observation: Any, metadata: dict[str, Any], *, snapshot: BrowserSnapshot | None = None) -> BrowserReplayResult:
    if inspect.isawaitable(observation):
        return BrowserReplayResult(mode, False, "async_browser_adapter_requires_async_runner", metadata, live_executed=False, browser_snapshot=snapshot)
    status = None
    headers: dict[str, Any] = {}
    body = ""
    if isinstance(observation, dict):
        status = observation.get("status") or observation.get("status_code")
        headers = observation.get("headers") or {}
        body = observation.get("body") or observation.get("text") or observation.get("body_sample") or ""
    else:
        status = getattr(observation, "status", None) or getattr(observation, "status_code", None)
        headers = getattr(observation, "headers", {}) or {}
        text = getattr(observation, "text", None)
        body = text() if callable(text) else (text or getattr(observation, "body", "") or "")
    response_meta = {"status_code": status, "headers": redact_mapping(dict(headers) if isinstance(headers, dict) else {})}
    if snapshot is None and body:
        snapshot = BrowserSnapshot.from_html(str(body), url=str(metadata.get("url") or ""))
    return BrowserReplayResult(
        mode,
        status is not None,
        "live_browser_executed" if status is not None else "browser_adapter_missing_status",
        metadata,
        response_metadata=response_meta,
        body_sample=redact_text(str(body)[:4000]),
        body_sha256=sha256_text(str(body)),
        live_executed=status is not None,
        browser_snapshot=snapshot,
    )


def _extract_forms(html: str, *, url: str = "") -> list[BrowserForm]:
    forms: list[BrowserForm] = []
    for index, match in enumerate(FORM_RE.finditer(html)):
        attrs = _attrs(match.group("attrs") or "")
        body = match.group("body") or ""
        action = str(attrs.get("action") or url)
        action = urljoin(url, action) if url and action else action
        method = str(attrs.get("method") or "GET").upper()
        fields: list[str] = []
        hidden: list[str] = []
        disabled: list[str] = []
        for field in INPUT_RE.finditer(body):
            fattrs = _attrs(field.group("attrs") or "")
            name = str(fattrs.get("name") or fattrs.get("id") or fattrs.get("aria-label") or "")
            if not name:
                continue
            fields.append(name)
            if str(fattrs.get("type") or "").lower() == "hidden" or "hidden" in fattrs:
                hidden.append(name)
            if "disabled" in fattrs:
                disabled.append(name)
        forms.append(BrowserForm(action=action, method=method, fields=_dedupe(fields), hidden_fields=_dedupe(hidden), disabled_fields=_dedupe(disabled), destructive_candidate=bool(DESTRUCTIVE_UI_RE.search(f"{method} {action} {body[:500]}")), metadata={"index": index, "read_only_extracted": True}))
    return forms


def _extract_buttons(html: str) -> list[BrowserElement]:
    buttons: list[BrowserElement] = []
    index = 0
    for match in BUTTON_TAG_RE.finditer(html):
        attrs = _attrs(match.group("attrs") or "")
        label = _clean_label(match.group("label") or attrs.get("value") or attrs.get("aria-label") or attrs.get("name") or attrs.get("id") or "")
        buttons.append(_button_from_attrs(attrs, label, index))
        index += 1
    for match in INPUT_BUTTON_RE.finditer(html):
        attrs = _attrs(match.group("attrs") or "")
        label = _clean_label(attrs.get("value") or attrs.get("aria-label") or attrs.get("name") or attrs.get("id") or "")
        buttons.append(_button_from_attrs(attrs, label, index))
        index += 1
    return buttons


def _button_from_attrs(attrs: dict[str, Any], label: str, index: int) -> BrowserElement:
    action = str(attrs.get("formaction") or attrs.get("data-action") or attrs.get("href") or "")
    disabled = "disabled" in attrs or str(attrs.get("aria-disabled") or "").lower() == "true"
    hidden = "hidden" in attrs or "display:none" in str(attrs.get("style") or "").replace(" ", "").lower() or str(attrs.get("type") or "").lower() == "hidden"
    return BrowserElement(
        label=label,
        action=action,
        method=str(attrs.get("formmethod") or "GET").upper(),
        selector=_selector(attrs, index),
        disabled=disabled,
        hidden=hidden,
        destructive_candidate=bool(DESTRUCTIVE_UI_RE.search(f"{label} {action}")),
        metadata={"index": index, "read_only_extracted": True},
    )


def _extract_routes(html: str, *, url: str = "") -> list[str]:
    routes: list[str] = []
    for regex in (ROUTE_RE, SCRIPT_ROUTE_RE):
        for match in regex.finditer(html):
            route = (match.groupdict().get("route") or "").rstrip(".,);]")
            if route:
                routes.append(urljoin(url, route) if url and route.startswith("/") else route)
    for match in ANCHOR_RE.finditer(html):
        attrs = _attrs(match.group("attrs") or "")
        href = str(attrs.get("href") or "")
        if href.startswith("/"):
            routes.append(urljoin(url, href) if url else href)
    return routes


def _extract_feature_flags(html: str) -> list[str]:
    flags: list[str] = []
    for match in FEATURE_FLAG_RE.finditer(html):
        flags.append(match.group(0))
    for key in re.findall(r"[\"']([A-Za-z0-9_.-]*(?:flag|feature|enabled|can[A-Z][A-Za-z]+)[A-Za-z0-9_.-]*)[\"']", html, flags=re.I):
        flags.append(key)
    return flags


def _extract_storage_refs(html: str) -> list[str]:
    return [match.group(2) for match in STORAGE_KEY_RE.finditer(html)]


def _attrs(text: str) -> dict[str, str | bool]:
    attrs: dict[str, str | bool] = {}
    for key, dq, sq, bare in ATTR_RE.findall(text or ""):
        attrs[key.lower()] = dq or sq or bare or ""
    for key in re.findall(r"\s(disabled|hidden|required|checked|selected)\b", text or "", flags=re.I):
        attrs[key.lower()] = True
    return attrs


def _clean_label(value: Any) -> str:
    value = re.sub(r"<[^>]+>", " ", str(value or ""))
    return re.sub(r"\s+", " ", value).strip()


def _selector(attrs: dict[str, Any], index: int) -> str:
    if attrs.get("id"):
        return "#" + str(attrs["id"])
    if attrs.get("name"):
        return f"[name='{attrs['name']}']"
    if attrs.get("data-testid"):
        return f"[data-testid='{attrs['data-testid']}']"
    return f"button:nth-of-type({index + 1})"


def _dedupe(values: Iterable[Any]) -> list[Any]:
    out: list[Any] = []
    seen: set[str] = set()
    for value in values:
        key = json.dumps(value, sort_keys=True, default=str) if isinstance(value, (dict, list)) else str(value)
        if not key or key in seen:
            continue
        seen.add(key)
        out.append(value)
    return out


def _keys(value: dict[str, Any] | Iterable[str] | None) -> list[str]:
    if value is None:
        return []
    if isinstance(value, dict):
        return _dedupe([str(k) for k in value.keys()])
    if isinstance(value, (str, bytes)):
        return [str(value)]
    return _dedupe([str(item) for item in value])


def route_hints_or_empty(route_hints: Iterable[str] | None) -> list[str]:
    if route_hints is None or isinstance(route_hints, (str, bytes)):
        return [str(route_hints)] if route_hints else []
    return [str(item) for item in route_hints]


def _hidden_or_admin_route(route: str, html: str) -> bool:
    lowered = route.lower()
    if any(marker in lowered for marker in ("/admin", "/internal", "/settings", "/kyc", "/billing", "/tenant")):
        return True
    return bool(re.search(rf"hidden[^>]+{re.escape(route)}|{re.escape(route)}[^<]+hidden", html, flags=re.I))


def _has_dom_material(request: dict[str, Any]) -> bool:
    return any(key in request for key in ("html", "dom", "response_body", "routes", "route_hints", "localStorage", "local_storage", "sessionStorage", "session_storage"))


def _destructive_request(request: dict[str, Any]) -> bool:
    method = str(request.get("method") or "GET").upper()
    target = f"{request.get('url') or request.get('endpoint') or ''} {request.get('body') or request.get('json') or ''}"
    return method not in {"GET", "HEAD", "OPTIONS"} and bool(DESTRUCTIVE_UI_RE.search(target))


def _read_page_content(page: Any) -> str:
    content = getattr(page, "content", None)
    if callable(content):
        value = content()
        return "" if inspect.isawaitable(value) else str(value or "")
    evaluate = getattr(page, "evaluate", None)
    if callable(evaluate):
        value = evaluate("() => document.documentElement.outerHTML")
        return "" if inspect.isawaitable(value) else str(value or "")
    return ""


def _read_storage_keys(page: Any) -> tuple[list[str], list[str]]:
    evaluate = getattr(page, "evaluate", None)
    if not callable(evaluate):
        return [], []
    value = evaluate("() => ({localStorage: Object.keys(window.localStorage || {}), sessionStorage: Object.keys(window.sessionStorage || {})})")
    if inspect.isawaitable(value) or not isinstance(value, dict):
        return [], []
    return _keys(value.get("localStorage") or []), _keys(value.get("sessionStorage") or [])
