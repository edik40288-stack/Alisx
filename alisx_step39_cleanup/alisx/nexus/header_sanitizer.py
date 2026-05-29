from __future__ import annotations

import re
from typing import Any

PSEUDO_HEADERS = {":authority", ":method", ":path", ":scheme", ":protocol", ":status"}
HOP_BY_HOP_HEADERS = {
    "host", "content-length", "connection", "proxy-connection", "keep-alive",
    "transfer-encoding", "te", "trailer", "upgrade", "accept-encoding",
}
BROWSER_CONTROLLED_HEADERS = {
    "cookie", "set-cookie", "user-agent", "origin", "referer", "referrer", "priority",
    "sec-fetch-site", "sec-fetch-mode", "sec-fetch-dest", "sec-fetch-user",
    "sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform", "sec-ch-ua-full-version-list",
}
SECRET_HEADERS = {"authorization", "cookie", "set-cookie", "x-csrf-token", "x-xsrf-token", "csrf-token"}
INVALID_HEADER_RE = re.compile(r"[^!#$%&'*+.^_`|~0-9A-Za-z-]")


def normalize_header_name(name: Any) -> str:
    """Normalize raw capture header names.

    Browser/CDP captures may carry bytes keys or HTTP/2 pseudo-headers.  Passing
    those keys directly to urllib/playwright fetch creates errors such as
    Invalid header name b':Authority'.  This function converts bytes to text and
    strips whitespace, but it does not redact secrets.
    """
    if name is None:
        return ""
    if isinstance(name, bytes):
        try:
            return name.decode("latin-1", errors="ignore").strip()
        except Exception:
            return ""
    return str(name).strip()


def is_forbidden_header_name(name: Any, *, browser: bool = False) -> bool:
    n = normalize_header_name(name)
    if not n:
        return True
    lk = n.lower()
    if lk in PSEUDO_HEADERS or lk.startswith(":"):
        return True
    if lk in HOP_BY_HOP_HEADERS:
        return True
    if INVALID_HEADER_RE.search(n):
        return True
    if browser and (lk in BROWSER_CONTROLLED_HEADERS or lk.startswith("sec-") or lk.startswith("proxy-")):
        return True
    return False


def sanitize_headers(
    headers: dict[Any, Any] | None,
    *,
    browser: bool = False,
    keep_secrets: bool = True,
    runtime_auth: str | None = None,
    prefer_runtime_auth: bool = True,
    bad_auth: bool = False,
) -> dict[str, str]:
    """Return headers safe for actual replay engines.

    This only removes technically impossible/forbidden headers by default.  It
    keeps Authorization/Cookie/CSRF unless keep_secrets=False.  For browser fetch,
    Cookie is still omitted because JS fetch cannot set it; credentials=include
    lets the browser attach cookies naturally.
    """
    out: dict[str, str] = {}
    for k, v in (headers or {}).items():
        if v is None:
            continue
        name = normalize_header_name(k)
        if is_forbidden_header_name(name, browser=browser):
            continue
        lk = name.lower()
        if not keep_secrets and lk in SECRET_HEADERS:
            continue
        if browser and lk in {"cookie", "set-cookie"}:
            continue
        sv = v.decode("latin-1", errors="ignore") if isinstance(v, bytes) else str(v)
        if sv.startswith("***redacted") or sv.startswith("<redacted"):
            continue
        if lk == "authorization" and not sv.strip():
            continue
        out[name] = sv
    if bad_auth:
        out = {k: v for k, v in out.items() if k.lower() not in SECRET_HEADERS and k.lower() != "authorization"}
        if not browser:
            out["Authorization"] = "Bearer invalid.invalid.invalid"
    elif runtime_auth and prefer_runtime_auth:
        out = {k: v for k, v in out.items() if k.lower() != "authorization"}
        out["Authorization"] = f"Bearer {runtime_auth}"
    elif runtime_auth and not any(k.lower() == "authorization" for k in out):
        out["Authorization"] = f"Bearer {runtime_auth}"
    return out
