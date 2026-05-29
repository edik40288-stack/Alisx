from __future__ import annotations

"""Surface Map Builder for ALISX.

Normalizes application surface from browser capture, HAR/input files, runtime
logs, legacy artifacts and in-scope asset metadata.  The builder emits endpoint
artifacts used by modeling and probe planning; it is not a decision source.
"""

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import parse_qs, urljoin, urlparse


@dataclass(frozen=True)
class EndpointArtifact:
    method: str
    url: str
    host: str
    path: str
    params: dict[str, list[str]] = field(default_factory=dict)
    body_schema_hint: dict[str, Any] = field(default_factory=dict)
    auth_required_hint: bool = False
    source_artifact: str | None = None
    source: str = "capture"
    families_candidates: list[str] = field(default_factory=list)
    capability_candidates: list[str] = field(default_factory=list)
    state_classes: list[str] = field(default_factory=list)
    entity_slots: list[str] = field(default_factory=list)
    risk_class: str = "read_only"
    graphql_endpoint: bool = False
    websocket_endpoint: bool = False
    form_endpoint: bool = False
    button_endpoint: bool = False
    route_endpoint: bool = False
    redirect_endpoint: bool = False
    admin_debug_source_map_candidate: bool = False
    source_map_candidate: bool = False
    static_asset: bool = False
    api_host: bool = False
    auth_flow: bool = False
    headers: dict[str, Any] = field(default_factory=dict)
    cors: dict[str, Any] = field(default_factory=dict)
    csp: dict[str, Any] = field(default_factory=dict)
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "method": self.method,
            "url": self.url,
            "host": self.host,
            "path": self.path,
            "params": dict(self.params),
            "body_schema_hint": dict(self.body_schema_hint),
            "auth_required": self.auth_required_hint,
            "auth_required_hint": self.auth_required_hint,
            "source": self.source,
            "source_artifact": self.source_artifact,
            "families_candidates": list(self.families_candidates),
            "capability_candidates": list(self.capability_candidates),
            "state_classes": list(self.state_classes),
            "entity_slots": list(self.entity_slots),
            "risk_class": self.risk_class,
            "risk": self.risk_class,
            "graphql_endpoint": self.graphql_endpoint,
            "websocket_endpoint": self.websocket_endpoint,
            "form_endpoint": self.form_endpoint,
            "button_endpoint": self.button_endpoint,
            "route_endpoint": self.route_endpoint,
            "redirect_endpoint": self.redirect_endpoint,
            "admin_debug_source_map_candidate": self.admin_debug_source_map_candidate,
            "source_map_candidate": self.source_map_candidate,
            "static_asset": self.static_asset,
            "api_host": self.api_host,
            "auth_flow": self.auth_flow,
            "headers": dict(self.headers),
            "cors": dict(self.cors),
            "csp": dict(self.csp),
            "metadata": dict(self.metadata),
        }


class SurfaceMapBuilder:
    def __init__(self, *, allowed_hosts: Iterable[str] | None = None) -> None:
        self.allowed_hosts = {h.lower() for h in allowed_hosts or [] if h}

    def build(self, artifacts: Iterable[dict[str, Any]]) -> list[EndpointArtifact]:
        normalized: dict[tuple[str, str, str, str], EndpointArtifact] = {}
        for item in artifacts:
            for endpoint in self._endpoints_from_artifact(item):
                if self.allowed_hosts and endpoint.host.lower() not in self.allowed_hosts:
                    continue
                key = (endpoint.method, endpoint.host.lower(), endpoint.path, json.dumps(endpoint.params, sort_keys=True))
                current = normalized.get(key)
                if current is None:
                    normalized[key] = endpoint
                else:
                    normalized[key] = _merge_endpoint(current, endpoint)
        return list(normalized.values())

    def _endpoints_from_artifact(self, item: dict[str, Any]) -> list[EndpointArtifact]:
        out: list[EndpointArtifact] = []
        reqs = item.get("requests") if isinstance(item.get("requests"), list) else None
        if reqs is not None:
            for req in reqs:
                if isinstance(req, dict):
                    out.extend(self._endpoints_from_artifact(req))
            return out
        entries = item.get("log", {}).get("entries") if isinstance(item.get("log"), dict) else None
        if isinstance(entries, list):
            for entry in entries:
                request = entry.get("request", {}) if isinstance(entry, dict) else {}
                if request:
                    out.extend(self._endpoints_from_artifact(_har_request_to_input(request)))
            return out
        url = str(item.get("url") or item.get("endpoint") or item.get("request_url") or "")
        if url:
            out.append(endpoint_from_request(item))
        out.extend(_extract_form_endpoints(item))
        out.extend(_extract_button_endpoints(item))
        out.extend(_extract_route_endpoints(item))
        out.extend(_extract_redirect_endpoints(item))
        for asset_url in _extract_asset_urls(item):
            out.append(endpoint_from_request({"method": "GET", "url": asset_url, "id": item.get("id") or item.get("source_artifact"), "source_type": "asset_parse"}))
        return out


def build_surface_map(requests: Iterable[dict[str, Any]], *, allowed_hosts: Iterable[str] | None = None) -> list[dict[str, Any]]:
    return [endpoint.to_dict() for endpoint in SurfaceMapBuilder(allowed_hosts=allowed_hosts).build(requests)]


def endpoint_from_request(request: dict[str, Any]) -> EndpointArtifact:
    method = str(request.get("method") or "GET").upper()
    raw_url = str(request.get("url") or request.get("endpoint") or request.get("request_url") or "")
    parsed = urlparse(raw_url)
    host = parsed.hostname or ""
    path = parsed.path or "/"
    params = {k: v for k, v in parse_qs(parsed.query, keep_blank_values=True).items()}
    body = request.get("json") or request.get("body") or request.get("postData") or {}
    body_schema = _body_schema_hint(body)
    headers = request.get("headers") or request.get("request_headers") or {}
    graphql_endpoint = _is_graphql_endpoint(raw_url, request)
    websocket_endpoint = raw_url.lower().startswith(("ws://", "wss://"))
    source_map_candidate = _is_source_map(path)
    static_asset = _is_static_asset(path)
    api_host = _is_api_host(host)
    auth_flow = _is_auth_endpoint(path)
    admin_candidate = _is_admin_debug_sourcemap_candidate(raw_url, path)
    families = _families(method, path, graphql_endpoint, admin_candidate)
    capabilities = _capabilities(method, path, graphql_endpoint)
    state_classes = _state_classes(path, graphql_endpoint, static_asset, auth_flow)
    entity_slots = _entity_slots(path, params, body_schema)
    risk_class = _risk_class(method, path, graphql_endpoint)
    auth_required = _auth_required(headers, path)
    header_info = _header_info(headers)
    cors = _cors_info(headers)
    csp = _csp_info(headers)
    return EndpointArtifact(
        method=method,
        url=_canonical_url(parsed),
        host=host,
        path=path,
        params=params,
        body_schema_hint=body_schema,
        auth_required_hint=auth_required,
        source_artifact=str(request.get("id") or request.get("request_id") or request.get("source_artifact") or raw_url),
        source=str(request.get("source") or request.get("source_type") or "capture"),
        families_candidates=families,
        capability_candidates=capabilities,
        state_classes=state_classes,
        entity_slots=entity_slots,
        risk_class=risk_class,
        graphql_endpoint=graphql_endpoint,
        websocket_endpoint=websocket_endpoint,
        form_endpoint=bool(request.get("form") or request.get("source_type") == "form"),
        button_endpoint=bool(request.get("button") or request.get("source_type") == "button"),
        route_endpoint=bool(request.get("route") or request.get("source_type") == "route"),
        redirect_endpoint=bool(request.get("redirect") or request.get("source_type") == "redirect"),
        admin_debug_source_map_candidate=admin_candidate,
        source_map_candidate=source_map_candidate,
        static_asset=static_asset,
        api_host=api_host,
        auth_flow=auth_flow,
        headers=header_info,
        cors=cors,
        csp=csp,
        metadata={
            "api_host": api_host,
            "websocket_url": websocket_endpoint,
            "static_asset": static_asset,
            "auth_endpoint": auth_flow,
            "cors_csp_header_info": header_info,
        },
    )


def load_surface_inputs(paths: Iterable[str | Path]) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for path in paths:
        p = Path(path)
        if not p.exists():
            continue
        files = [p] if p.is_file() else sorted(p.glob("*.json"))
        for file in files:
            try:
                payload = json.loads(file.read_text(encoding="utf-8"))
            except Exception:
                continue
            if isinstance(payload, list):
                items.extend([x for x in payload if isinstance(x, dict)])
            elif isinstance(payload, dict):
                items.append(payload)
    return items


def _har_request_to_input(request: dict[str, Any]) -> dict[str, Any]:
    headers = {h.get("name", ""): h.get("value", "") for h in request.get("headers", []) if isinstance(h, dict)}
    return {"method": request.get("method", "GET"), "url": request.get("url", ""), "headers": headers, "id": request.get("url", "")}


def _canonical_url(parsed) -> str:
    if not parsed.scheme and not parsed.netloc:
        return parsed.path or "/"
    base = f"{parsed.scheme}://{parsed.netloc}{parsed.path or '/'}"
    return base + (f"?{parsed.query}" if parsed.query else "")


def _body_schema_hint(body: Any) -> dict[str, Any]:
    if isinstance(body, str):
        try:
            body = json.loads(body)
        except Exception:
            return {"type": "string", "length": len(body)} if body else {}
    if isinstance(body, dict):
        return {str(k): type(v).__name__ for k, v in body.items()}
    return {}


def _is_graphql_endpoint(url: str, request: dict[str, Any]) -> bool:
    body = request.get("json") or request.get("body") or request.get("graphql") or {}
    if isinstance(body, str):
        try:
            body = json.loads(body)
        except Exception:
            body = {}
    return "graphql" in url.lower() or (isinstance(body, dict) and ("query" in body or "operationName" in body))


def _is_admin_debug_sourcemap_candidate(url: str, path: str) -> bool:
    lowered = f"{url} {path}".lower()
    return any(token in lowered for token in ("/admin", "/debug", "debug=", ".map", "sourcemap", "source-map", "/internal", "/actuator"))


def _families(method: str, path: str, graphql: bool, admin_candidate: bool) -> list[str]:
    fam = []
    if method in {"GET", "HEAD", "OPTIONS"}:
        fam.append("authorization")
    else:
        fam.extend(["workflow", "state_transition"])
    if graphql:
        fam.append("graphql")
    if admin_candidate:
        fam.append("admin_debug_exposure")
    if _is_auth_endpoint(path):
        fam.append("authentication")
    return sorted(set(fam))


def _capabilities(method: str, path: str, graphql: bool) -> list[str]:
    clean = [part for part in path.strip("/").split("/") if part and not part.isdigit()]
    noun = clean[-1] if clean else "root"
    if graphql:
        return ["graphql_operation"]
    verb = "view" if method in {"GET", "HEAD", "OPTIONS"} else "mutate"
    return [f"{verb}_{noun.replace('-', '_')}"]


def _risk_class(method: str, path: str, graphql: bool) -> str:
    lowered = path.lower()
    if any(x in lowered for x in ("withdraw", "transfer", "password", "kyc", "delete")):
        return "blocked_sensitive_mutation" if method not in {"GET", "HEAD", "OPTIONS"} else "sensitive_read"
    if method not in {"GET", "HEAD", "OPTIONS"}:
        return "state_changing"
    return "read_only"


def _auth_required(headers: dict[str, Any], path: str) -> bool:
    lowered_headers = {str(k).lower(): str(v) for k, v in dict(headers or {}).items()}
    if any(k in lowered_headers for k in ("authorization", "cookie", "x-csrf-token", "x-xsrf-token")):
        return True
    return not _is_auth_endpoint(path)


def _is_api_host(host: str) -> bool:
    return host.lower().startswith("api.") or ".api." in host.lower()


def _is_static_asset(path: str) -> bool:
    return path.lower().endswith((".js", ".css", ".png", ".jpg", ".jpeg", ".svg", ".map"))


def _is_auth_endpoint(path: str) -> bool:
    lowered = path.lower()
    return any(token in lowered for token in ("login", "logout", "signup", "signin", "oauth", "sso", "password-reset"))


def _header_info(headers: dict[str, Any]) -> dict[str, Any]:
    lowered = {str(k).lower(): str(v) for k, v in dict(headers or {}).items()}
    return {k: lowered[k] for k in ("content-security-policy", "access-control-allow-origin", "access-control-allow-credentials") if k in lowered}


def _extract_asset_urls(item: dict[str, Any]) -> list[str]:
    text = "\n".join(str(item.get(k, "")) for k in ("body", "response_body", "js", "source", "log"))
    urls = re.findall(r"https?://[^\s'\"<>]+", text)
    base = item.get("url") or item.get("endpoint") or ""
    rels = re.findall(r"['\"](/[^'\"<>\s]+)['\"]", text)
    if base:
        urls.extend(urljoin(str(base), rel) for rel in rels)
    return urls


def _merge_endpoint(a: EndpointArtifact, b: EndpointArtifact) -> EndpointArtifact:
    return EndpointArtifact(
        method=a.method,
        url=a.url,
        host=a.host,
        path=a.path,
        params={**a.params, **b.params},
        body_schema_hint={**a.body_schema_hint, **b.body_schema_hint},
        auth_required_hint=a.auth_required_hint or b.auth_required_hint,
        source_artifact=",".join(sorted(set(filter(None, [a.source_artifact, b.source_artifact])))),
        source="|".join(sorted(set(filter(None, [a.source, b.source])))) or "capture",
        families_candidates=sorted(set(a.families_candidates + b.families_candidates)),
        capability_candidates=sorted(set(a.capability_candidates + b.capability_candidates)),
        state_classes=sorted(set(a.state_classes + b.state_classes)),
        entity_slots=sorted(set(a.entity_slots + b.entity_slots)),
        risk_class=a.risk_class if a.risk_class != "read_only" else b.risk_class,
        graphql_endpoint=a.graphql_endpoint or b.graphql_endpoint,
        websocket_endpoint=a.websocket_endpoint or b.websocket_endpoint,
        form_endpoint=a.form_endpoint or b.form_endpoint,
        button_endpoint=a.button_endpoint or b.button_endpoint,
        route_endpoint=a.route_endpoint or b.route_endpoint,
        redirect_endpoint=a.redirect_endpoint or b.redirect_endpoint,
        admin_debug_source_map_candidate=a.admin_debug_source_map_candidate or b.admin_debug_source_map_candidate,
        source_map_candidate=a.source_map_candidate or b.source_map_candidate,
        static_asset=a.static_asset or b.static_asset,
        api_host=a.api_host or b.api_host,
        auth_flow=a.auth_flow or b.auth_flow,
        headers={**a.headers, **b.headers},
        cors={**a.cors, **b.cors},
        csp={**a.csp, **b.csp},
        metadata={**a.metadata, **b.metadata, "duplicate_normalized": True},
    )

# ---- Deep surface extractors -------------------------------------------------

def _extract_form_endpoints(item: dict[str, Any]) -> list[EndpointArtifact]:
    forms = item.get("forms") if isinstance(item.get("forms"), list) else []
    base = str(item.get("url") or item.get("page_url") or item.get("base_url") or "")
    out: list[EndpointArtifact] = []
    for idx, form in enumerate(forms):
        if not isinstance(form, dict):
            continue
        action = str(form.get("action") or form.get("url") or base or "")
        if base and action:
            action = urljoin(base, action)
        if not action:
            continue
        out.append(endpoint_from_request({
            "method": str(form.get("method") or "GET").upper(),
            "url": action,
            "body": form.get("fields") or form.get("inputs") or {},
            "headers": item.get("headers") or {},
            "id": f"{item.get('id') or item.get('source_artifact') or 'form'}:{idx}",
            "source_type": "form",
            "form": True,
        }))
    return out


def _extract_button_endpoints(item: dict[str, Any]) -> list[EndpointArtifact]:
    buttons = item.get("buttons") if isinstance(item.get("buttons"), list) else []
    base = str(item.get("url") or item.get("page_url") or item.get("base_url") or "")
    out: list[EndpointArtifact] = []
    for idx, button in enumerate(buttons):
        if not isinstance(button, dict):
            continue
        target = str(button.get("action") or button.get("href") or button.get("url") or "")
        if base and target:
            target = urljoin(base, target)
        if not target:
            continue
        out.append(endpoint_from_request({
            "method": str(button.get("method") or "GET").upper(),
            "url": target,
            "headers": item.get("headers") or {},
            "id": f"{item.get('id') or item.get('source_artifact') or 'button'}:{idx}",
            "source_type": "button",
            "button": True,
        }))
    return out


def _extract_route_endpoints(item: dict[str, Any]) -> list[EndpointArtifact]:
    routes = item.get("routes") if isinstance(item.get("routes"), list) else []
    base = str(item.get("url") or item.get("page_url") or item.get("base_url") or "")
    out: list[EndpointArtifact] = []
    for idx, route in enumerate(routes):
        if isinstance(route, dict):
            route_url = str(route.get("url") or route.get("path") or route.get("route") or "")
            method = str(route.get("method") or "GET").upper()
        else:
            route_url = str(route)
            method = "GET"
        if base and route_url:
            route_url = urljoin(base, route_url)
        if not route_url:
            continue
        out.append(endpoint_from_request({
            "method": method,
            "url": route_url,
            "headers": item.get("headers") or {},
            "id": f"{item.get('id') or item.get('source_artifact') or 'route'}:{idx}",
            "source_type": "route",
            "route": True,
        }))
    return out


def _extract_redirect_endpoints(item: dict[str, Any]) -> list[EndpointArtifact]:
    redirects: list[Any] = []
    if isinstance(item.get("redirects"), list):
        redirects.extend(item["redirects"])
    headers = item.get("headers") or item.get("response_headers") or {}
    if isinstance(headers, dict) and (headers.get("location") or headers.get("Location")):
        redirects.append(headers.get("location") or headers.get("Location"))
    base = str(item.get("url") or item.get("page_url") or item.get("base_url") or "")
    out: list[EndpointArtifact] = []
    for idx, redir in enumerate(redirects):
        target = str(redir.get("url") if isinstance(redir, dict) else redir)
        if base and target:
            target = urljoin(base, target)
        if not target:
            continue
        out.append(endpoint_from_request({
            "method": "GET",
            "url": target,
            "headers": headers if isinstance(headers, dict) else {},
            "id": f"{item.get('id') or item.get('source_artifact') or 'redirect'}:{idx}",
            "source_type": "redirect",
            "redirect": True,
        }))
    return out


def _state_classes(path: str, graphql: bool, static_asset: bool, auth_flow: bool) -> list[str]:
    if graphql:
        return ["graphql"]
    if static_asset:
        return ["static_asset"]
    if auth_flow:
        return ["auth"]
    parts = [p for p in path.strip("/").split("/") if p]
    classes: list[str] = []
    for part in parts:
        if _looks_variable(part):
            continue
        if part.lower() in {"api", "v1", "v2", "v3", "admin", "internal"}:
            continue
        classes.append(part.replace("-", "_"))
    return classes[-2:] or ["root"]


def _entity_slots(path: str, params: dict[str, list[str]], body_schema: dict[str, Any]) -> list[str]:
    slots: list[str] = []
    parts = [p for p in path.strip("/").split("/") if p]
    for i, part in enumerate(parts):
        if part.startswith("{") and part.endswith("}"):
            slots.append(part.strip("{}"))
        elif _looks_variable(part):
            parent = parts[i - 1].rstrip("s") if i > 0 else "object"
            slots.append(f"{parent}_id")
    for key in list(params) + list(body_schema):
        lowered = str(key).lower()
        if lowered.endswith("id") or lowered.endswith("_id") or lowered in {"id", "uuid", "user", "account"}:
            slots.append(str(key))
    return sorted(set(slots))


def _looks_variable(part: str) -> bool:
    return bool(re.fullmatch(r"[0-9]+|[0-9a-fA-F-]{8,}|[A-Za-z0-9_-]{12,}", part))


def _is_source_map(path: str) -> bool:
    lowered = path.lower()
    return lowered.endswith(".map") or "sourcemap" in lowered or "source-map" in lowered


def _cors_info(headers: dict[str, Any]) -> dict[str, Any]:
    lowered = {str(k).lower(): str(v) for k, v in dict(headers or {}).items()}
    return {k: lowered[k] for k in ("access-control-allow-origin", "access-control-allow-credentials", "access-control-allow-methods", "access-control-allow-headers") if k in lowered}


def _csp_info(headers: dict[str, Any]) -> dict[str, Any]:
    lowered = {str(k).lower(): str(v) for k, v in dict(headers or {}).items()}
    return {"content-security-policy": lowered["content-security-policy"]} if "content-security-policy" in lowered else {}
