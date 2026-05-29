from __future__ import annotations

from typing import Any
from urllib.parse import urlparse

HIGH_VALUE_MARKERS = {
    "admin": 18, "billing": 17, "payment": 17, "checkout": 15, "invoice": 14,
    "invite": 16, "oauth": 16, "sso": 15, "graphql": 15, "upload": 13, "export": 13,
    "members": 15, "member": 12, "roles": 16, "role": 14, "internal": 18, "webhook": 15,
    "workspace": 12, "organization": 12, "tenant": 15, "token": 16, "session": 15,
}
AUTH_MARKERS = {"auth", "login", "logout", "session", "token", "oauth", "sso", "callback", "password", "mfa", "2fa", "verify"}
WRITE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


def endpoint_text(endpoint: str) -> str:
    parsed = urlparse(str(endpoint))
    path = parsed.path or str(endpoint)
    return path.lower()


def auth_sensitivity(endpoint: str, method: str = "GET", evidence: dict[str, Any] | None = None) -> float:
    text = endpoint_text(endpoint)
    score = 0.0
    if method.upper() in WRITE_METHODS:
        score += 8
    if any(m in text for m in AUTH_MARKERS):
        score += 18
    headers = str((evidence or {}).get("headers", "")).lower()
    if "authorization" in headers or "bearer" in headers or "cookie" in headers:
        score += 10
    if any(k in text for k in ("/me", "/self", "/account")):
        score += 6
    return min(score, 25.0)


def business_impact(endpoint: str, method: str = "GET") -> float:
    text = endpoint_text(endpoint)
    score = 0.0
    for marker, value in HIGH_VALUE_MARKERS.items():
        if marker in text:
            score += value
    if method.upper() in WRITE_METHODS:
        score += 6
    if "delete" in text or method.upper() == "DELETE":
        score += 7
    return min(score, 25.0)


def explicit_priority_reasons(endpoint: str, method: str = "GET") -> list[str]:
    text = endpoint_text(endpoint)
    reasons: list[str] = []
    for marker in sorted(HIGH_VALUE_MARKERS):
        if marker in text:
            reasons.append(f"high-value endpoint marker: {marker}")
    if method.upper() in WRITE_METHODS:
        reasons.append(f"state-changing method: {method.upper()}")
    return reasons[:8]
