from __future__ import annotations

import hashlib
import json
import re
from dataclasses import asdict, dataclass, field
from typing import Any
from urllib.parse import urlparse

_TYPE_KEYS = ("type", "event", "action", "op", "operation", "channel", "topic", "subscription")
_OBJECT_KEYS = ("id", "object_id", "workspace_id", "project_id", "team_id", "tenant_id", "user_id", "invoice_id", "file_id")
_SUB_RE = re.compile(r"(subscribe|subscription|listen|join|watch|channel|topic|presence|notify|notification)", re.I)


def stable_ws_id(*parts: Any) -> str:
    raw = json.dumps(parts, sort_keys=True, ensure_ascii=False, default=str)
    return "ws_" + hashlib.sha256(raw.encode("utf-8", errors="ignore")).hexdigest()[:24]


@dataclass(slots=True)
class WebSocketMessageSchema:
    schema_id: str
    endpoint: str
    host: str
    message_type: str = "unknown"
    role: str = "unknown"
    actor_id: str = ""
    direction: str = "unknown"
    keys: list[str] = field(default_factory=list)
    object_refs: list[str] = field(default_factory=list)
    subscription_hint: bool = False
    server_push: bool = False
    state_hint: str = "unknown"
    sample_redacted: dict[str, Any] = field(default_factory=dict)
    evidence: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def learn_message_schemas(input_dir: Any, reports: dict[str, Any], top: int = 500) -> list[WebSocketMessageSchema]:
    records: list[WebSocketMessageSchema] = []
    seen: set[str] = set()
    for event in _iter_runtime_events(reports):
        endpoint = str(event.get("endpoint") or event.get("url") or "")
        if not endpoint:
            continue
        data = event.get("payload") if "payload" in event else event.get("data")
        payload = _parse_payload(data)
        role = str(event.get("role") or event.get("related_role") or event.get("actor_role") or "unknown")
        actor_id = str(event.get("actor_id") or "")
        direction = str(event.get("direction") or _direction_from_type(event.get("type")))
        msg_type = _message_type(payload, event)
        keys = _keys(payload)
        refs = _object_refs(payload)
        sid = stable_ws_id(endpoint, role, direction, msg_type, keys, refs[:12])
        if sid in seen:
            continue
        seen.add(sid)
        records.append(WebSocketMessageSchema(
            schema_id=sid,
            endpoint=endpoint,
            host=urlparse(endpoint).netloc or endpoint.split("/")[0],
            message_type=msg_type,
            role=role,
            actor_id=actor_id,
            direction=direction,
            keys=keys[:80],
            object_refs=refs[:80],
            subscription_hint=_is_subscription(payload, msg_type, endpoint),
            server_push=direction in {"inbound", "server"},
            state_hint=_state_hint(payload, msg_type, endpoint),
            sample_redacted=_redact(payload),
            evidence={"source": event.get("source") or "browser_runtime", "event_type": event.get("type"), "page_url": event.get("page_url") or event.get("document_url")},
        ))
        if len(records) >= top:
            return records
    for asset in _iter_recon_websockets(reports):
        endpoint = str(asset.get("endpoint") or asset.get("url") or "")
        if not endpoint:
            continue
        sid = stable_ws_id(endpoint, asset.get("source"), "surface")
        if sid in seen:
            continue
        seen.add(sid)
        records.append(WebSocketMessageSchema(
            schema_id=sid,
            endpoint=endpoint,
            host=str(asset.get("host") or urlparse(endpoint).netloc or "unknown"),
            message_type="surface_only",
            role="unknown",
            direction="surface",
            subscription_hint=True,
            state_hint=_state_hint({}, "surface_only", endpoint),
            evidence={"source": "recon_surface", "asset_id": asset.get("asset_id"), "tags": asset.get("tags") or []},
        ))
        if len(records) >= top:
            break
    # MAX_POWER/local labs often expose realtime only as an HTTP page (/realtime)
    # plus a conventional /ws endpoint. Do not leave WebSocket auth partial just
    # because no JS hook event was captured. Convert high-confidence first-party
    # realtime surfaces into WS surface schemas so the replay planner can produce
    # subscription tasks.
    for asset in _iter_realtime_http_surfaces(reports):
        endpoint = str(asset.get("endpoint") or asset.get("url") or "")
        if not endpoint:
            continue
        sid = stable_ws_id(endpoint, asset.get("source"), "realtime_fallback")
        if sid in seen:
            continue
        seen.add(sid)
        records.append(WebSocketMessageSchema(
            schema_id=sid,
            endpoint=endpoint,
            host=urlparse(endpoint).netloc or "unknown",
            message_type="subscribe",
            role=str(asset.get("role") or "unknown"),
            direction="surface",
            keys=["type", "channel", "tenant", "project", "subscription"],
            object_refs=[str(x) for x in asset.get("object_refs", [])][:50],
            subscription_hint=True,
            state_hint="tenant" if "tenant" in endpoint.lower() or "workspace" in endpoint.lower() else "realtime",
            evidence={"source": "realtime_http_fallback", "origin": asset.get("origin")},
        ))
        if len(records) >= top:
            break
    return records


def _iter_runtime_events(reports: dict[str, Any]):
    br = reports.get("browser_runtime") or {}
    for ev in br.get("live_runtime_events") or []:
        if not isinstance(ev, dict):
            continue
        t = str(ev.get("type") or "").lower()
        data = ev.get("data") or {}
        if "websocket" in t or (isinstance(data, dict) and str(data.get("url") or "").startswith(("ws://", "wss://"))):
            norm = dict(ev)
            if isinstance(data, dict):
                norm.setdefault("endpoint", data.get("url"))
                norm.setdefault("payload", data.get("payload") or data.get("message") or data.get("data"))
            yield norm
    for sig in br.get("websocket_workflows") or []:
        if not isinstance(sig, dict):
            continue
        ev = {"type": "websocket_surface", "endpoint": sig.get("related_endpoint") or (sig.get("evidence") or {}).get("url"), "data": sig.get("evidence") or {}, "source": "browser_runtime_signal"}
        yield ev


def _iter_recon_websockets(reports: dict[str, Any]):
    for asset in (reports.get("recon") or {}).get("assets", []) or []:
        if isinstance(asset, dict) and (asset.get("service") == "websocket" or "websocket" in [str(x).lower() for x in (asset.get("tags") or [])]):
            yield asset



def _iter_realtime_http_surfaces(reports: dict[str, Any]):
    candidates: list[dict[str, Any]] = []
    for key in ("recon", "browser_runtime", "workflow", "mutation", "identity_lab"):
        data = reports.get(key) or {}
        try:
            blob = json.dumps(data, ensure_ascii=False, default=str)
        except Exception:
            blob = str(data)
        for m in re.finditer(r"https?://[^\s'\"]+", blob):
            url = m.group(0).rstrip('.,)]}')
            low = url.lower()
            if any(x in low for x in ("/realtime", "/ws", "websocket", "socket", "subscribe", "channel")):
                candidates.append({"url": _http_to_ws(url), "source": key, "origin": url})
    # If the app has a /realtime page but no explicit ws URL in reports, infer
    # the conventional first-party /ws endpoint on the same origin.
    for item in list(candidates):
        origin = str(item.get("origin") or "")
        if "/realtime" in origin.lower():
            parsed = urlparse(origin)
            if parsed.scheme and parsed.netloc:
                candidates.append({"url": ("wss" if parsed.scheme == "https" else "ws") + "://" + parsed.netloc + "/ws", "source": item.get("source"), "origin": origin})
    seen = set()
    for item in candidates:
        url = str(item.get("url") or "")
        if url and url not in seen:
            seen.add(url)
            yield item


def _http_to_ws(url: str) -> str:
    if url.startswith("ws://") or url.startswith("wss://"):
        return url
    if url.startswith("https://"):
        return "wss://" + url[len("https://"):]
    if url.startswith("http://"):
        return "ws://" + url[len("http://"):]
    return url

def _parse_payload(value: Any) -> Any:
    if isinstance(value, str):
        s = value.strip()
        if not s:
            return {}
        try:
            return json.loads(s)
        except Exception:
            return {"_raw_type": "text", "text_preview": s[:300]}
    return value if value is not None else {}


def _message_type(payload: Any, event: dict[str, Any]) -> str:
    if isinstance(payload, dict):
        for k in _TYPE_KEYS:
            if payload.get(k):
                return str(payload.get(k))[:120]
    t = str(event.get("type") or "")
    if "open" in t:
        return "open"
    if "message" in t:
        return "message"
    return "unknown"


def _direction_from_type(t: Any) -> str:
    s = str(t or "").lower()
    if "send" in s or "out" in s or "client" in s:
        return "outbound"
    if "message" in s or "in" in s or "server" in s:
        return "inbound"
    if "open" in s:
        return "open"
    return "unknown"


def _keys(payload: Any) -> list[str]:
    out: list[str] = []
    def walk(v: Any, prefix: str = "") -> None:
        if len(out) >= 120:
            return
        if isinstance(v, dict):
            for k, val in v.items():
                key = f"{prefix}.{k}" if prefix else str(k)
                out.append(key)
                walk(val, key)
        elif isinstance(v, list):
            for item in v[:8]:
                walk(item, prefix)
    walk(payload)
    return list(dict.fromkeys(out))


def _object_refs(payload: Any) -> list[str]:
    refs: list[str] = []
    def walk(v: Any, key: str = "") -> None:
        if len(refs) >= 100:
            return
        if isinstance(v, dict):
            for k, val in v.items():
                if str(k) in _OBJECT_KEYS and isinstance(val, (str, int)):
                    refs.append(str(val))
                walk(val, str(k))
        elif isinstance(v, list):
            for item in v[:20]:
                walk(item, key)
        elif isinstance(v, (str, int)) and key in _OBJECT_KEYS:
            refs.append(str(v))
    walk(payload)
    return list(dict.fromkeys(refs))


def _is_subscription(payload: Any, msg_type: str, endpoint: str) -> bool:
    blob = json.dumps(payload, ensure_ascii=False, default=str)[:1200] + " " + str(msg_type) + " " + endpoint
    return bool(_SUB_RE.search(blob))


def _state_hint(payload: Any, msg_type: str, endpoint: str) -> str:
    blob = (json.dumps(payload, ensure_ascii=False, default=str) + " " + str(msg_type) + " " + endpoint).lower()
    for term in ("role", "permission", "billing", "invite", "presence", "notification", "workspace", "tenant", "export", "admin"):
        if term in blob:
            return term
    return "unknown"


def _redact(payload: Any) -> dict[str, Any]:
    def clean(v: Any) -> Any:
        if isinstance(v, dict):
            out = {}
            for k, val in v.items():
                if any(s in str(k).lower() for s in ("token", "secret", "password", "cookie", "authorization")):
                    out[k] = "<redacted>"
                else:
                    out[k] = clean(val)
            return out
        if isinstance(v, list):
            return [clean(x) for x in v[:8]]
        if isinstance(v, str) and len(v) > 160:
            return v[:160] + "…"
        return v
    cleaned = clean(payload)
    return cleaned if isinstance(cleaned, dict) else {"value": cleaned}
