from __future__ import annotations

import re
from typing import Any
from .runtime_schema import RuntimeSignal, make_signal, stable_hash

API_HINT_RE = re.compile(r"/(api|graphql|v\d+|internal|admin|ajax|rpc|rest|members|roles|invite|billing|upload|export)(/|$|\?)", re.I)
SENSITIVE_PARAM_RE = re.compile(r"(token|key|secret|session|auth|jwt|bearer|password|csrf)", re.I)


def analyze_fetch_xhr(events: list[dict[str, Any]], captured_urls: set[str]) -> list[RuntimeSignal]:
    out: list[RuntimeSignal] = []
    seen: set[str] = set()
    for event in events:
        if event.get("type") not in {"fetch", "xhr_open", "fetch_response", "xhr_response"}:
            continue
        data = event.get("data") or {}
        url = str(data.get("url") or data.get("responseURL") or "")
        if not url:
            continue
        key = stable_hash({"family": "fetch_xhr", "url": url, "type": event.get("type")})
        if key in seen:
            continue
        seen.add(key)
        hidden = url not in captured_urls and API_HINT_RE.search(url)
        leakish = bool(SENSITIVE_PARAM_RE.search(url))
        if hidden or leakish:
            out.append(make_signal(
                "hidden_api_endpoint" if hidden else "sensitive_url_material",
                "fetch_xhr_trace",
                f"Frontend runtime observed {'hidden API endpoint' if hidden else 'sensitive URL material'}: {url[:180]}",
                confidence=0.78 if hidden else 0.62,
                severity_hint="medium" if hidden else "low",
                evidence={"event_type": event.get("type"), "url": url, "captured_before": url in captured_urls, "method": data.get("method"), "page_url": event.get("url")},
                related_endpoint=url,
                next_action="Map this endpoint into Threat Graph and compare backend authorization against Workflow role matrix.",
            ))
    return out
