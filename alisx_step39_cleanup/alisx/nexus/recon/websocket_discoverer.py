from __future__ import annotations

import re
from typing import Any
from .surface_asset import SurfaceAsset, make_asset, normalize_host

WS_RE = re.compile(r"wss?://[^\s'\"<>`]+")


def discover_websockets(assets: list[SurfaceAsset], reports: dict[str, Any]) -> list[SurfaceAsset]:
    out: list[SurfaceAsset] = []
    for a in assets:
        low = (a.endpoint or "").lower()
        if "websocket" in low or "/ws" in low or "socket" in low or a.service == "websocket":
            out.append(make_asset(host=a.host, endpoint=a.endpoint, service="websocket", technology="WebSocket", auth_required=a.auth_required, confidence=max(a.confidence, 0.75), source="websocket_discoverer", kind="endpoint", method="GET", tags=list(a.tags) + ["websocket"], evidence={"derived_from": a.asset_id}))
    text = _stringify(reports)[:1000000]
    for url in WS_RE.findall(text):
        out.append(make_asset(host=normalize_host(url), endpoint=url, service="websocket", technology="WebSocket", auth_required="unknown", confidence=0.72, source="websocket_discoverer", kind="endpoint", method="GET", tags=["websocket"], evidence={"url": url[:300]}))
    return out


def _stringify(obj: Any) -> str:
    try:
        import json
        return json.dumps(obj, ensure_ascii=False, default=str)
    except Exception:
        return str(obj)
