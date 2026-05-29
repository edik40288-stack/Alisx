from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from alisx.core.loader import load_dir
from alisx.core.models import RequestEnvelope, Role
from alisx.nexus.header_sanitizer import sanitize_headers

AUTH_HINTS = ("authorization", "cookie", "x-csrf-token", "x-xsrf-token", "csrf-token")
HIGH_VALUE_HINTS = ("graphql", "kyc", "session", "wallet", "affiliate", "oauth", "account", "security", "profile")


def _env_on(name: str, default: str = "false") -> bool:
    return os.getenv(name, default).strip().lower() in {"1", "true", "yes", "on"}


def _endpoint_family(url: str) -> str:
    p = urlparse(url or "")
    path = (p.path or "/").lower()
    if "graphql" in path:
        return f"{p.netloc.lower()}::graphql"
    # Keep API family reasonably stable while avoiding exact-query brittleness.
    parts = [x for x in path.split("/") if x]
    if len(parts) >= 4 and parts[0] in {"api", "v1", "v2"}:
        return f"{p.netloc.lower()}::/" + "/".join(parts[:4])
    if len(parts) >= 3:
        return f"{p.netloc.lower()}::/" + "/".join(parts[:3])
    return f"{p.netloc.lower()}::{path}"


def _has_auth(headers: dict[str, Any] | None) -> bool:
    h = {str(k).lower(): str(v) for k, v in (headers or {}).items() if v is not None}
    return any(k in h and h[k] and not h[k].startswith("***") for k in AUTH_HINTS)


def _score_env(e: RequestEnvelope, source_mtime: float) -> int:
    blob = (e.url + " " + json.dumps(e.body, default=str)[:1500]).lower()
    score = 0
    if e.status and 200 <= int(e.status) < 300:
        score += 80
    if _has_auth(e.headers):
        score += 50
    if e.method.upper() == "POST":
        score += 10
    if any(x in blob for x in HIGH_VALUE_HINTS):
        score += 20
    score += min(30, int(source_mtime) % 1000000 // 40000)  # weak deterministic freshness nudge
    return score


@dataclass
class RequestTemplate:
    role: Role
    method: str
    url: str
    headers: dict[str, str]
    family: str
    source: str
    score: int
    status: int | None


class LastGoodRequestTemplateStore:
    """Indexes captured successful requests for request-first replay.

    This is deliberately boring and deterministic: before touching browser/CDP,
    replay layers should try the latest good request headers/cookies from capture.
    It prevents the bot from breaking its own state with page navigation when the
    required auth material is already in the recorded traffic.
    """

    def __init__(self, input_dir: str | Path = "data/input"):
        self.input_dir = Path(input_dir)
        self._loaded = False
        self._templates: list[RequestTemplate] = []

    def load(self) -> None:
        if self._loaded:
            return
        self._loaded = True
        templates: list[RequestTemplate] = []
        for e in load_dir(self.input_dir):
            if e.role not in {Role.ATTACKER, Role.VICTIM}:
                continue
            if not e.status or not (200 <= int(e.status) < 300):
                continue
            if not _has_auth(e.headers):
                continue
            try:
                mtime = Path(e.source).stat().st_mtime
            except Exception:
                mtime = 0
            templates.append(RequestTemplate(
                role=e.role,
                method=e.method.upper(),
                url=e.url,
                headers=sanitize_headers(e.headers, browser=False, keep_secrets=True),
                family=_endpoint_family(e.url),
                source=e.source,
                score=_score_env(e, mtime),
                status=e.status,
            ))
        templates.sort(key=lambda t: t.score, reverse=True)
        self._templates = templates

    def candidates(self, role: Role, url: str, method: str, limit: int | None = None) -> list[RequestTemplate]:
        self.load()
        limit = limit or int(os.getenv("ALISX_REQUEST_TEMPLATE_ROTATION_LIMIT", "8"))
        fam = _endpoint_family(url)
        host = urlparse(url).netloc.lower()
        method = method.upper()
        exact: list[RequestTemplate] = []
        family: list[RequestTemplate] = []
        hostwide: list[RequestTemplate] = []
        for t in self._templates:
            if t.role != role:
                continue
            if t.url == url and t.method == method:
                exact.append(t)
            elif t.family == fam:
                family.append(t)
            elif urlparse(t.url).netloc.lower() == host and any(x in (t.url + url).lower() for x in HIGH_VALUE_HINTS):
                hostwide.append(t)
        out = exact + family + hostwide
        seen = set()
        unique = []
        for t in out:
            key = (t.source, t.url, t.method)
            if key in seen:
                continue
            seen.add(key)
            unique.append(t)
            if len(unique) >= limit:
                break
        return unique

    def merge_headers(self, base_headers: dict[str, Any] | None, template: RequestTemplate | None) -> dict[str, str]:
        base = sanitize_headers(base_headers or {}, browser=False, keep_secrets=True)
        if not template:
            return base
        # Template auth/session headers win. Request-specific content-type/accept remain if present.
        merged = dict(base)
        for k, v in template.headers.items():
            lk = k.lower()
            if lk in AUTH_HINTS or lk in {"x-device-id", "x-client-id", "x-requested-with"}:
                merged[k] = v
        return sanitize_headers(merged, browser=False, keep_secrets=True)


_STORE: LastGoodRequestTemplateStore | None = None


def get_template_store(input_dir: str | Path = "data/input") -> LastGoodRequestTemplateStore:
    global _STORE
    if _STORE is None or Path(input_dir) != _STORE.input_dir:
        _STORE = LastGoodRequestTemplateStore(input_dir)
    return _STORE
