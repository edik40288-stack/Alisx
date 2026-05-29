from __future__ import annotations

import re
from typing import Any

from .surface_asset import SurfaceAsset, make_asset, normalize_host, normalize_endpoint

_URL_RE = re.compile(r"https?://[^\s\"'<>]+", re.I)
_PATH_RE = re.compile(r"(?:Disallow|Allow|Sitemap):\s*([^\s#]+)", re.I)


def parse_robots_sitemap(reports: dict[str, Any], seeds: list[str]) -> list[SurfaceAsset]:
    out: list[SurfaceAsset] = []
    texts = _collect_texts(reports)
    for text in texts:
        for url in _URL_RE.findall(text):
            host = normalize_host(url)
            ep = normalize_endpoint(url)
            if host:
                out.append(make_asset(host=host, endpoint=ep, service="web", technology="robots/sitemap", auth_required="unknown", confidence=0.55, source="robots_sitemap_parser", kind="endpoint", method="GET", tags=["robots_sitemap"], evidence={"url": url, "active": False}))
        for path in _PATH_RE.findall(text):
            if path.startswith("http"):
                continue
            for host in seeds[:20]:
                out.append(make_asset(host=host, endpoint=path, service="web", technology="robots/sitemap", auth_required="unknown", confidence=0.5, source="robots_sitemap_parser", kind="endpoint", method="GET", tags=["robots_sitemap"], evidence={"path": path, "active": False}))
    return out


def _collect_texts(reports: dict[str, Any]) -> list[str]:
    texts: list[str] = []
    for value in reports.values():
        if isinstance(value, dict):
            for key in ("robots", "sitemap", "robots_txt", "sitemap_xml", "raw", "text"):
                v = value.get(key)
                if isinstance(v, str):
                    texts.append(v)
        elif isinstance(value, str):
            texts.append(value)
    return texts
