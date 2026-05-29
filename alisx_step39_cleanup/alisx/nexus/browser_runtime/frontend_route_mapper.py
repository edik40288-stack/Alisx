from __future__ import annotations

import re
from typing import Any
from .runtime_schema import RuntimeSignal, make_signal, stable_hash

ROUTE_HINT_RE = re.compile(r"/(admin|settings|billing|invite|members|roles|workspace|org|tenant|upload|export|oauth|callback)", re.I)
AUTH_CHECK_RE = re.compile(r"(isAdmin|hasRole|permissions?|scopes?|featureFlag|tenantId|workspaceId|owner|member|guest|can[A-Z])")
SOURCEMAP_RE = re.compile(r"sourceMappingURL=([^\s*]+)|\.map($|\?)", re.I)


def analyze_routes(events: list[dict[str, Any]], captured_urls: set[str]) -> list[RuntimeSignal]:
    out: list[RuntimeSignal] = []
    seen: set[str] = set()
    for e in events:
        if e.get("type") != "route":
            continue
        data = e.get("data") or {}
        href = str(data.get("href") or e.get("url") or "")
        path = str(data.get("path") or "")
        if not href or href in seen:
            continue
        seen.add(href)
        if href not in captured_urls and ROUTE_HINT_RE.search(path or href):
            out.append(make_signal(
                "frontend_hidden_route",
                "frontend_route_mapper",
                f"Frontend route discovered outside captured request inventory: {href[:180]}",
                confidence=0.64,
                severity_hint="low",
                evidence={"href": href, "path": path, "hash": data.get("hash"), "captured_before": href in captured_urls},
                related_endpoint=href,
                next_action="Navigate manually or with existing guarded browser agent to capture backend requests for this route.",
            ))
    return out


def analyze_frontend_auth(scripts: list[str]) -> list[RuntimeSignal]:
    out: list[RuntimeSignal] = []
    seen: set[str] = set()
    for src in scripts:
        for match in AUTH_CHECK_RE.finditer(src or ""):
            start = max(0, match.start() - 120)
            end = min(len(src), match.end() + 180)
            preview = src[start:end]
            sid = stable_hash(preview)
            if sid in seen:
                continue
            seen.add(sid)
            out.append(make_signal(
                "frontend_auth_check",
                "frontend_route_mapper",
                f"Frontend-only auth/role check hint `{match.group(0)}` observed in script material.",
                confidence=0.48,
                severity_hint="info",
                evidence={"symbol": match.group(0), "preview": preview[:500]},
                next_action="Compare frontend check against backend behavior using Workflow role matrix and Differential Engine.",
            ))
            if len(out) >= 80:
                return out
    return out


def analyze_source_maps(scripts: list[str], script_urls: list[str] | None = None) -> list[RuntimeSignal]:
    out: list[RuntimeSignal] = []
    seen: set[str] = set()
    for url in script_urls or []:
        if SOURCEMAP_RE.search(url):
            sid = stable_hash(url)
            if sid not in seen:
                seen.add(sid)
                out.append(make_signal("source_map_exposed", "frontend_route_mapper", f"Source map URL observed: {url[:180]}", confidence=0.66, severity_hint="low", evidence={"url": url}, related_endpoint=url, next_action="Use source map only as code-audit context; do not treat as vulnerability without impact."))
    for src in scripts:
        for m in SOURCEMAP_RE.finditer(src or ""):
            val = m.group(1) or m.group(0)
            sid = stable_hash(val)
            if sid not in seen:
                seen.add(sid)
                out.append(make_signal("source_map_reference", "frontend_route_mapper", f"Source map reference observed: {val[:180]}", confidence=0.58, severity_hint="info", evidence={"reference": val}, next_action="Correlate exposed symbols with frontend auth checks and hidden API endpoints."))
    return out
