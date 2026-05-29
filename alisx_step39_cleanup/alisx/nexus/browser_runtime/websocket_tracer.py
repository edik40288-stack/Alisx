from __future__ import annotations

import re
from typing import Any
from .runtime_schema import RuntimeSignal, make_signal

WORKFLOW_HINT_RE = re.compile(r"(socket|ws|realtime|stream|graphql|subscription|chat|notify|presence|collab|admin|billing|invite|role)", re.I)


def analyze_websockets(events: list[dict[str, Any]]) -> list[RuntimeSignal]:
    out: list[RuntimeSignal] = []
    seen: set[str] = set()
    counts: dict[str, int] = {}
    for e in events:
        data = e.get("data") or {}
        if not isinstance(data, dict):
            data = {}
        url = str(data.get("url") or "")
        if e.get("type") == "websocket_message" and url:
            counts[url] = counts.get(url, 0) + 1
    for e in events:
        if e.get("type") != "websocket_open":
            continue
        data = e.get("data") or {}
        if not isinstance(data, dict):
            data = {}
        url = str(data.get("url") or "")
        if not url or url in seen:
            continue
        seen.add(url)
        if WORKFLOW_HINT_RE.search(url) or counts.get(url, 0):
            out.append(make_signal(
                "websocket_workflow",
                "websocket_trace",
                f"Runtime opened WebSocket workflow surface: {url[:180]}",
                confidence=0.7 if counts.get(url, 0) else 0.55,
                severity_hint="medium",
                evidence={"url": url, "protocols": data.get("protocols"), "message_count": counts.get(url, 0), "page_url": e.get("url")},
                related_endpoint=url,
                next_action="Model WebSocket route as workflow endpoint; compare roles and state transitions before any replay.",
            ))
    return out
