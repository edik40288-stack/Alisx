from __future__ import annotations

from pathlib import Path
from typing import Any
import json

from .config import Stage2Config
from .util import json_load


def _cookie_header_from_session(session: dict[str, Any]) -> str:
    cookies = session.get("cookies") or []
    pairs = []
    if isinstance(cookies, list):
        for c in cookies:
            if not isinstance(c, dict):
                continue
            name = c.get("name")
            value = c.get("value")
            if name is not None and value is not None:
                pairs.append(f"{name}={value}")
    return "; ".join(pairs)


def build_base_headers(config: Stage2Config) -> dict[str, str]:
    headers: dict[str, str] = {
        "User-Agent": "ALISX-Stage2/0.1 authorized-security-testing",
        "Accept": "application/json,text/html;q=0.9,*/*;q=0.8",
    }
    headers.update(config.extra_headers)
    if config.session_state_path and Path(config.session_state_path).exists():
        session = json_load(config.session_state_path)
        static_headers = session.get("static_headers") if isinstance(session, dict) else {}
        if isinstance(static_headers, dict):
            for k, v in static_headers.items():
                if v and str(k).lower() not in {"cookie", "authorization"}:
                    headers[str(k)] = str(v)
        cookie_header = _cookie_header_from_session(session) if isinstance(session, dict) else ""
        if cookie_header:
            headers["Cookie"] = cookie_header
        # Optional storage bearer hint: conservative, only if explicit token value field exists.
        for storage_name in ("local_storage", "session_storage"):
            storage = session.get(storage_name) if isinstance(session, dict) else {}
            if isinstance(storage, dict) and not config.authorization_header:
                for key, value in storage.items():
                    lk = str(key).lower()
                    if value and ("access_token" in lk or lk == "token" or "jwt" in lk):
                        token = str(value)
                        if token.count(".") >= 2 or len(token) > 20:
                            headers.setdefault("Authorization", f"Bearer {token}")
                            break

        if "Authorization" not in headers:
            for item in session.get("ws_tokens", []) if isinstance(session.get("ws_tokens"), list) else []:
                value = item.get("value") if isinstance(item, dict) else None
                if value and ("bearer" in str(value).lower() or str(value).count(".") >= 2):
                    token = str(value).replace("Bearer ", "").replace("bearer ", "")
                    headers.setdefault("Authorization", f"Bearer {token}")
                    break
        if "Authorization" not in headers:
            indexed = session.get("indexed_db") if isinstance(session, dict) else {}
            text = json.dumps(indexed, default=str) if indexed else ""
            import re
            m = re.search(r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+", text)
            if m:
                headers.setdefault("Authorization", f"Bearer {m.group(0)}")
    if config.cookie_header:
        headers["Cookie"] = config.cookie_header
    if config.authorization_header:
        headers["Authorization"] = config.authorization_header
    return headers


def merge_required_headers(base: dict[str, str], observed_names: list[str]) -> dict[str, str]:
    headers = dict(base)
    for name in observed_names:
        lname = name.lower()
        if lname in {"host", "content-length", "cookie", "authorization"}:
            continue
        canonical = "-".join(p.capitalize() for p in name.split("-"))
        headers.setdefault(canonical, "")
    return headers
