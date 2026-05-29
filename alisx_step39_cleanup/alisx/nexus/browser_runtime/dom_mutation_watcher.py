from __future__ import annotations

import re
from typing import Any
from .runtime_schema import RuntimeSignal, make_signal, stable_hash

DANGEROUS_DOM_RE = re.compile(r"(innerHTML|outerHTML|insertAdjacentHTML|document\.write|srcdoc|onerror|onload|javascript:|<script|dangerouslySetInnerHTML)", re.I)
SINK_NODE_RE = re.compile(r"(SCRIPT|IFRAME|OBJECT|EMBED|FORM|INPUT)", re.I)


def analyze_dom(events: list[dict[str, Any]], scripts: list[str] | None = None) -> list[RuntimeSignal]:
    out: list[RuntimeSignal] = []
    scripts = scripts or []
    seen: set[str] = set()
    for src in scripts:
        if DANGEROUS_DOM_RE.search(src or ""):
            sid = stable_hash(src[:500])
            if sid not in seen:
                seen.add(sid)
                out.append(make_signal(
                    "dom_xss_sink_hint",
                    "dom_mutation_watcher",
                    "Frontend source contains dangerous DOM sink hint.",
                    confidence=0.54,
                    severity_hint="low",
                    evidence={"source_preview": src[:500]},
                    next_action="Trace input sources into this sink before treating as exploitable DOM XSS.",
                ))
    for e in events:
        if e.get("type") != "route":
            continue
        # route events are useful context only; DOM batches are often exported separately.
    for e in events:
        if e.get("type") != "dom_mutation":
            continue
        sample = ((e.get("data") or {}).get("sample") or [])
        if any(SINK_NODE_RE.search(str(item.get("target") or "")) for item in sample if isinstance(item, dict)):
            sid = stable_hash(sample)
            if sid not in seen:
                seen.add(sid)
                out.append(make_signal(
                    "dom_mutation_sensitive_node",
                    "dom_mutation_watcher",
                    "DOM mutation touched a sensitive node type.",
                    confidence=0.5,
                    severity_hint="info",
                    evidence={"sample": sample[:10], "page_url": e.get("url")},
                    next_action="Correlate mutation timing with URL parameters, storage changes and postMessage events.",
                ))
    return out
