from __future__ import annotations

"""Shared request/capture helpers.

This module replaces the old copy-pasted helper blocks that existed in capture
and legacy nexus modules.  Keep helpers deterministic and side-effect free;
real triage decisions stay in request_triage.py.
"""

import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from alisx.core.request_triage import TriageBucket, triage_request

SECRET_HEADERS = {"authorization", "cookie", "set-cookie", "x-csrf-token", "x-xsrf-token", "csrf-token", "x-csrf", "x-xsrf"}


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat()


def sha(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, default=str).encode()).hexdigest()[:20]


def read_json(path: str | Path) -> Any:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def write_json(path: str | Path, data: Any) -> None:
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(json.dumps(data, ensure_ascii=False, indent=2, sort_keys=True), encoding="utf-8")


def host(url: str) -> str:
    return (urlparse(url).hostname or "").lower()


def route_key(url: str, method: str = "GET") -> str:
    parsed = urlparse(url)
    parts = [re.sub(r"(?i)^[0-9a-f-]{8,}$", "{id}", x) for x in parsed.path.split("/") if x]
    parts = ["{id}" if re.fullmatch(r"\d+", x) else x for x in parts]
    return f"{method.upper()} {parsed.hostname or ''}/" + "/".join(parts)


def is_noise(url: str, headers: dict[str, Any] | None = None, resource_type: str = "", method: str = "GET", body: Any = None) -> bool:
    return triage_request(url, method, headers, body, resource_type).bucket == TriageBucket.DROP


def body_present(method: str, body: Any) -> bool:
    return method.upper() not in {"POST", "PATCH", "PUT", "DELETE"} or body not in (None, "", {}, [])


def marker_from_headers_body(headers: dict[str, Any] | None, body: Any = None, cookies_ref: str | None = None) -> str:
    header_map = headers or {}
    candidates: list[str] = []
    for key, value in header_map.items():
        lower_key = str(key).lower()
        if lower_key in {"x-account-id", "x-user-id", "x-login", "x-email", "x-session-id"}:
            candidates.append(f"{lower_key}:{value}")
    if isinstance(body, dict):
        for key in ("account_id", "user_id", "email", "username", "owner_id"):
            if body.get(key):
                candidates.append(f"{key}:{body[key]}")
    if cookies_ref:
        candidates.append(f"cookies:{cookies_ref}")
    return sha(candidates or header_map)


def split_headers(headers: dict[str, Any] | None) -> tuple[dict[str, Any], dict[str, Any]]:
    public: dict[str, Any] = {}
    private: dict[str, Any] = {}
    for key, value in (headers or {}).items():
        if str(key).lower() in SECRET_HEADERS:
            private[key] = value
            public[key] = f"***private:{sha(str(value))}***"
        else:
            public[key] = value
    return public, private


def extract_object_ids(obj: Any) -> list[dict[str, str]]:
    ids: list[dict[str, str]] = []

    def walk(value: Any, path: str = "") -> None:
        if isinstance(value, dict):
            for key, child in value.items():
                next_path = (path + "." + str(key)).strip(".")
                if re.search(r"(^id$|_id$|Id$|uuid|object)", str(key)) and isinstance(child, (str, int)):
                    ids.append({"path": next_path, "value": str(child)})
                walk(child, next_path)
        elif isinstance(value, list):
            for idx, child in enumerate(value):
                walk(child, f"{path}[{idx}]")

    walk(obj)
    return ids
