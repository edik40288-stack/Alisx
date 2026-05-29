from __future__ import annotations

import re
from typing import Any
from .surface_asset import SurfaceAsset, make_asset, normalize_host

HOST_RE = re.compile(r"(?<![A-Za-z0-9.-])([A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)+)(?![A-Za-z0-9.-])")


def collect_subdomains(envs: list[Any], reports: dict[str, Any], seeds: list[str] | None = None) -> list[SurfaceAsset]:
    assets: list[SurfaceAsset] = []
    seen: set[str] = set()

    def add(host: str, source: str, confidence: float = 0.7, evidence: dict[str, Any] | None = None):
        h = normalize_host(host)
        if not h or h in seen or "." not in h:
            return
        seen.add(h)
        tags = _host_tags(h)
        assets.append(make_asset(host=h, endpoint="/", service="dns", technology="unknown", confidence=confidence, source=source, kind="host", tags=tags, evidence=evidence or {}))

    for s in seeds or []:
        add(s, "seed", 0.95)
    for env in envs:
        add(getattr(env, "url", ""), "capture_url", 0.9, {"url": getattr(env, "url", "")})
        for v in (getattr(env, "headers", {}) or {}).values():
            for m in HOST_RE.findall(str(v)):
                add(m, "capture_header", 0.55)
    for key, report in reports.items():
        for m in HOST_RE.findall(_stringify(report)[:500000]):
            add(m, f"report:{key}", 0.5)
    return assets


def _host_tags(host: str) -> list[str]:
    tags: list[str] = []
    labels = host.split(".")
    hints = set(labels)
    for tag in ("dev", "staging", "stage", "test", "qa", "admin", "api", "mobile", "internal", "beta", "old", "legacy"):
        if tag in hints or any(part.startswith(tag + "-") for part in labels):
            tags.append(tag)
    return tags


def _stringify(obj: Any) -> str:
    try:
        import json
        return json.dumps(obj, ensure_ascii=False, default=str)
    except Exception:
        return str(obj)
