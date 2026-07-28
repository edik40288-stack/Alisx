from __future__ import annotations

import json
import re
import time
from urllib.parse import urlencode, urljoin, urlparse, urlunparse, parse_qsl
from typing import Any

from .auth import merge_required_headers
from .models import Endpoint, Param, RequestSpec, Mutation

PLACEHOLDER_RE = re.compile(r"\{([^{}]+)\}")


def _origin_from_context(ctx: dict[str, Any]) -> str:
    origin = ctx.get("target_origin") or ctx.get("target_url") or ""
    if origin:
        return str(origin).rstrip("/") + "/"
    return ""


def _value_for_param(param: Param | None) -> str:
    if param and param.example is not None:
        return str(param.example)
    t = (param.type if param else "").lower()
    n = (param.name if param else "").lower()
    if "uuid" in t:
        return "00000000-0000-4000-8000-000000000001"
    if "int" in t or n.endswith("_id") or n == "id":
        return "1"
    if "bool" in t:
        return "true"
    return "sample"


def concrete_url(endpoint: Endpoint, ctx: dict[str, Any]) -> str:
    raw = endpoint.raw_url or endpoint.path_template
    parsed = urlparse(raw)
    if parsed.scheme and parsed.netloc:
        url = raw
    else:
        base = _origin_from_context(ctx)
        url = urljoin(base, raw if raw.startswith("/") else "/" + raw)
    replacements = {p.name: _value_for_param(p) for p in endpoint.params if p.location == "path"}
    def repl(match: re.Match[str]) -> str:
        return replacements.get(match.group(1), "1")
    parsed = urlparse(url)
    path = PLACEHOLDER_RE.sub(repl, parsed.path)
    q_pairs = []
    for k, v in parse_qsl(parsed.query, keep_blank_values=True):
        if v.startswith("{") and v.endswith("}"):
            param = next((p for p in endpoint.params if p.location == "query" and p.name == k), None)
            v = _value_for_param(param)
        q_pairs.append((k, v))
    return urlunparse((parsed.scheme, parsed.netloc, path, "", urlencode(q_pairs), ""))


def body_from_params(endpoint: Endpoint) -> tuple[bytes | None, str | None, str]:
    body_params = [p for p in endpoint.params if p.location in {"body", "json", "form"}]
    if not body_params:
        return None, None, endpoint.content_type or ""
    ctype = endpoint.content_type or "application/json"
    data = {p.name: _value_for_param(p) for p in body_params}
    if "json" in ctype or not ctype:
        text = json.dumps(data, ensure_ascii=False)
        return text.encode("utf-8"), text, "application/json"
    if "x-www-form-urlencoded" in ctype or "form" in ctype:
        text = urlencode(data)
        return text.encode("utf-8"), text, "application/x-www-form-urlencoded"
    text = json.dumps(data, ensure_ascii=False)
    return text.encode("utf-8"), text, ctype



def _csrf_header_for(endpoint: Endpoint, ctx: dict[str, Any]) -> tuple[dict[str, str], list[str]]:
    notes: list[str] = []
    headers: dict[str, str] = {}
    mapping = ((ctx.get("auth_layer") or {}).get("csrf_mapping") or ctx.get("csrf_mapping") or {})
    if not isinstance(mapping, dict):
        return headers, notes
    candidates = []
    source_url = endpoint.metadata.get("source_page_url") or endpoint.source_node.get("source_page_url")
    for key in [source_url, endpoint.raw_url, endpoint.path_template]:
        if key and key in mapping and isinstance(mapping[key], dict):
            candidates.append(mapping[key])
    if not candidates:
        candidates.extend(v for v in mapping.values() if isinstance(v, dict) and (v.get("endpoint_url") == endpoint.raw_url or v.get("source_page_url") == source_url))
    if not candidates:
        return headers, notes
    rec = candidates[0]
    ttl = int(rec.get("ttl_seconds") or 300)
    captured = float(rec.get("captured_at_epoch") or 0)
    if captured and time.time() - captured > ttl:
        notes.append("requires_fresh_csrf")
        return headers, notes
    name = rec.get("header_name") or rec.get("token_name") or "X-CSRF-Token"
    value = rec.get("token_value")
    if name and value:
        headers[str(name)] = str(value)
        notes.append("csrf_from_stage1_mapping")
    return headers, notes

def build_request(endpoint: Endpoint, ctx: dict[str, Any], base_headers: dict[str, str], mutation: Mutation | None = None, config: Any | None = None) -> RequestSpec:
    recorded = endpoint.metadata.get("recorded_request") if isinstance(endpoint.metadata, dict) else None
    if isinstance(recorded, dict):
        url = str(recorded.get("url") or concrete_url(endpoint, ctx))
        rec_headers = {str(k): str(v) for k, v in (recorded.get("headers") or {}).items()} if isinstance(recorded.get("headers"), dict) else {}
        # Actor headers/session tokens override stale recorded secrets; other recorded headers preserve workflow shape.
        headers = {k: v for k, v in rec_headers.items() if str(k).lower() not in {"cookie", "authorization"}}
        headers.update(base_headers)
        body_text = recorded.get("body_text")
        body_text = str(body_text) if body_text is not None else None
        body = body_text.encode("utf-8") if body_text is not None else None
        ctype = str(recorded.get("content_type") or rec_headers.get("content-type") or rec_headers.get("Content-Type") or endpoint.content_type or "")
    else:
        url = concrete_url(endpoint, ctx)
        headers = merge_required_headers(base_headers, endpoint.auth_requirements.get("required_headers", []) if isinstance(endpoint.auth_requirements, dict) else [])
        body, body_text, ctype = body_from_params(endpoint)
    csrf_headers, notes = _csrf_header_for(endpoint, ctx)
    headers.update(csrf_headers)
    content_type_methods = set(getattr(config, "content_type_methods", ["POST", "PUT", "PATCH", "DELETE"])) if config is not None else {"POST", "PUT", "PATCH", "DELETE"}
    if ctype and endpoint.method.upper() in content_type_methods:
        headers.setdefault("Content-Type", ctype)
    if mutation and mutation.executable:
        url, body, body_text, ctype, header_updates = apply_mutation(endpoint, url, body_text, ctype, mutation)
        # Header updates are also the env-controlled way to remove auth material.
        # A None value means: drop any existing header with this name, case-insensitively.
        drop_names = {str(k).lower() for k, v in header_updates.items() if v is None}
        if drop_names:
            headers = {k: v for k, v in headers.items() if str(k).lower() not in drop_names}
        for k, v in header_updates.items():
            if v is not None:
                headers[str(k)] = str(v)
        if ctype:
            headers.setdefault("Content-Type", ctype)
    return RequestSpec(endpoint_id=endpoint.id, method=endpoint.method.upper(), url=url, headers=headers, body=body, body_text=body_text, content_type=ctype, notes=notes)


def _ensure_json_body(body_text: str | None) -> dict[str, Any]:
    if not body_text:
        return {}
    try:
        data = json.loads(body_text)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def apply_mutation(endpoint: Endpoint, url: str, body_text: str | None, content_type: str, mutation: Mutation) -> tuple[str, bytes | None, str | None, str, dict[str, str]]:
    header_updates: dict[str, str] = {}
    parsed = urlparse(url)
    pairs = parse_qsl(parsed.query, keep_blank_values=True)

    if mutation.location == "header_drop":
        drops = mutation.mutated_value if isinstance(mutation.mutated_value, list) else [mutation.mutated_value]
        for name in drops:
            if not name:
                continue
            n = str(name)
            header_updates[n] = None
            header_updates[n.lower()] = None
            header_updates[n.title()] = None
            if n.lower() == "cookie":
                header_updates["Cookie"] = None
            if n.lower() == "authorization":
                header_updates["Authorization"] = None
        return url, body_text.encode("utf-8") if body_text else None, body_text, content_type, header_updates

    if mutation.location == "query_append":
        pairs.append((mutation.parameter, "" if mutation.mutated_value is None else str(mutation.mutated_value)))
        return urlunparse((parsed.scheme, parsed.netloc, parsed.path, "", urlencode(pairs), "")), body_text.encode("utf-8") if body_text else None, body_text, content_type, header_updates

    if mutation.mutation_type == "graphql_probe":
        text = json.dumps({"query": str(mutation.mutated_value)}, ensure_ascii=False)
        return url, text.encode("utf-8"), text, "application/json", header_updates

    if mutation.mutation_type == "jwt_authorization_candidate" or mutation.location == "header":
        header_updates[str(mutation.original_value or mutation.parameter)] = str(mutation.mutated_value)
        return url, body_text.encode("utf-8") if body_text else None, body_text, content_type, header_updates

    if mutation.location == "url":
        new_path = str(mutation.mutated_value)
        if not new_path.startswith("/"):
            new_path = "/" + new_path
        return urlunparse((parsed.scheme, parsed.netloc, new_path, "", parsed.query, "")), body_text.encode("utf-8") if body_text else None, body_text, content_type, header_updates

    if mutation.location == "query":
        found = False
        new_pairs = []
        for k, v in pairs:
            if k == mutation.parameter:
                new_pairs.append((k, "" if mutation.mutated_value is None else str(mutation.mutated_value)))
                found = True
            else:
                new_pairs.append((k, v))
        if not found:
            new_pairs.append((mutation.parameter, "" if mutation.mutated_value is None else str(mutation.mutated_value)))
        return urlunparse((parsed.scheme, parsed.netloc, parsed.path, "", urlencode(new_pairs), "")), None, None, content_type, header_updates

    if mutation.location == "path":
        parts = parsed.path.split("/")
        changed = False
        out = []
        for part in parts:
            if not changed and (part.isdigit() or PLACEHOLDER_RE.fullmatch(part)):
                out.append(str(mutation.mutated_value))
                changed = True
            else:
                out.append(part)
        return urlunparse((parsed.scheme, parsed.netloc, "/".join(out), "", parsed.query, "")), None, None, content_type, header_updates

    if mutation.location in {"body", "json", "form"}:
        if "x-www-form-urlencoded" in content_type or "form" in content_type:
            pairs = parse_qsl(body_text or "", keep_blank_values=True)
            found = False
            out = []
            for k, v in pairs:
                if k == mutation.parameter:
                    out.append((k, "" if mutation.mutated_value is None else str(mutation.mutated_value)))
                    found = True
                else:
                    out.append((k, v))
            if not found:
                out.append((mutation.parameter, "" if mutation.mutated_value is None else str(mutation.mutated_value)))
            text = urlencode(out)
            return url, text.encode("utf-8"), text, "application/x-www-form-urlencoded", header_updates
        data = _ensure_json_body(body_text)
        data[mutation.parameter] = mutation.mutated_value
        text = json.dumps(data, ensure_ascii=False)
        return url, text.encode("utf-8"), text, "application/json", header_updates

    return url, body_text.encode("utf-8") if body_text else None, body_text, content_type, header_updates



def refresh_csrf_for_endpoint(endpoint: Endpoint, ctx: dict[str, Any], base_headers: dict[str, str], replay: Any, config: Any | None = None) -> bool:
    """CSRF refresh controlled by .env via config.csrf_refresh_method."""
    source_url = endpoint.metadata.get("source_page_url") or endpoint.source_node.get("source_page_url")
    if not source_url:
        return False
    method = getattr(config, "csrf_refresh_method", "GET") if config is not None else "GET"
    spec = RequestSpec(endpoint_id="csrf_refresh", method=str(method).upper(), url=source_url, headers=base_headers, notes=["csrf_refresh_source_page"])
    response = replay.send(spec)
    if response.error or not response.body_sample:
        return False
    patterns = [
        r"(?:name|property)=[\"']([^\"']*(?:csrf|xsrf|token)[^\"']*)[\"'][^>]*(?:value|content)=[\"']([^\"']+)[\"']",
        r"(?:value|content)=[\"']([^\"']+)[\"'][^>]*(?:name|property)=[\"']([^\"']*(?:csrf|xsrf|token)[^\"']*)[\"']",
    ]
    name = value = None
    m = re.search(patterns[0], response.body_sample, re.I)
    if m:
        name, value = m.group(1), m.group(2)
    else:
        m = re.search(patterns[1], response.body_sample, re.I)
        if m:
            value, name = m.group(1), m.group(2)
    if not name or not value:
        return False
    mapping = ctx.setdefault("csrf_mapping", {})
    mapping[source_url] = {
        "token_name": name,
        "token_value": value,
        "source_page_url": source_url,
        "endpoint_url": endpoint.raw_url,
        "header_name": "X-CSRF-Token" if "csrf" in name.lower() or "xsrf" in name.lower() else name,
        "captured_at_epoch": time.time(),
        "ttl_seconds": int(getattr(config, "csrf_ttl_seconds", 300)) if config is not None else 300,
    }
    return True
