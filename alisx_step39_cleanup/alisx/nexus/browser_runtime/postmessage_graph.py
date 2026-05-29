from __future__ import annotations

import re
from typing import Any
from .runtime_schema import RuntimeSignal, make_signal, stable_hash

WILDCARD_RE = re.compile(r"^\*$|null|undefined|about:blank", re.I)
TRUST_HINT_RE = re.compile(r"(token|auth|jwt|session|secret|admin|role|permission|csrf|oauth)", re.I)


def analyze_postmessages(events: list[dict[str, Any]]) -> list[RuntimeSignal]:
    out: list[RuntimeSignal] = []
    seen: set[str] = set()
    for e in events:
        if e.get("type") not in {"postmessage_send", "postmessage_receive"}:
            continue
        data = e.get("data") or {}
        if not isinstance(data, dict):
            data = {}
        target = str(data.get("targetOrigin") or data.get("origin") or "")
        preview = str(data.get("preview") or "")
        wildcard = bool(WILDCARD_RE.search(target))
        sensitive = bool(TRUST_HINT_RE.search(preview))
        if not (wildcard or sensitive):
            continue
        key = stable_hash({"type": e.get("type"), "target": target, "preview": preview[:80]})
        if key in seen:
            continue
        seen.add(key)
        out.append(make_signal(
            "postmessage_trust_edge",
            "postmessage_graph",
            f"postMessage trust edge with {'wildcard/opaque origin' if wildcard else 'sensitive payload hint'} observed.",
            confidence=0.74 if wildcard and sensitive else 0.58,
            severity_hint="medium" if sensitive else "low",
            evidence={"event_type": e.get("type"), "origin_or_target": target, "preview": preview[:240], "page_url": e.get("url")},
            next_action="Validate origin checks and message schema in frontend code; link sender/receiver as TrustBoundary in Threat Graph.",
        ))
    return out
