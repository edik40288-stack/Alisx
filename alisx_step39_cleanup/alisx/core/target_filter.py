from __future__ import annotations

"""Target-owned intake filtering for env-driven live runs.

This keeps old/manual captures from another host out of a run without creating
a new execution path. It is used only before the existing brain/NEXUS route
loads capture envelopes.
"""

from typing import Any
from urllib.parse import urlparse

from alisx.core.env_policy import env_host_allowed_for_target


def _host(url: str | None) -> str:
    try:
        return (urlparse(str(url or "")).hostname or "").lower().strip("[]")
    except Exception:
        return ""


def same_target_url(url: str | None, target_url: str | None) -> bool:
    target_host = _host(target_url)
    if not target_host:
        return True
    host = _host(url)
    return host == target_host or env_host_allowed_for_target(host)


def filter_envelopes_to_target(envelopes: list[Any], target_url: str | None) -> list[Any]:
    target_host = _host(target_url)
    if not target_host:
        return list(envelopes or [])
    out: list[Any] = []
    for env in envelopes or []:
        url = getattr(env, "url", None)
        if url is None and isinstance(env, dict):
            req = env.get("request") if isinstance(env.get("request"), dict) else env
            url = req.get("url") if isinstance(req, dict) else env.get("url")
        if same_target_url(url, target_url):
            out.append(env)
    return out
