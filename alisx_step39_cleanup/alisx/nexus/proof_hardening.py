from __future__ import annotations

import json
import os
import re
from typing import Any

SECRET_HEADERS = {"authorization", "cookie", "set-cookie", "x-csrf-token", "x-xsrf-token", "csrf-token", "x-auth-token", "x-access-token"}
JWT_RE = re.compile(r"eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}")
BEARER_RE = re.compile(r"(?i)Bearer\s+[A-Za-z0-9._\-]+")
COOKIE_PAIR_RE = re.compile(r"(?i)(^|[;\s,])([A-Za-z0-9_\-]{2,60})=([^;\n,]{8,})")

PUBLIC_ROUTE_MARKERS = (
    "/_next/", ".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2",
    "/cdn/", "/assets/", "/images/", "/fonts/", "/api/third-party/news", "cointelegraph", "terms-of-use",
    "privacy-policy", "/about", "/learn", "/institutional", "/investor", "/market-trading-rules", "/risk-policy",
    "/disclosure/", "/careers", "/whitepapers", "/custody", "_rsc=",
)
HIGH_VALUE_ROUTE_MARKERS = (
    "graphql", "kyc", "wallet", "withdraw", "deposit", "transaction", "account", "customer", "session",
    "security", "mfa", "api-key", "api_keys", "apikey", "affiliate", "profile", "settings", "user", "balance", "pnl",
    "limit", "notification", "beneficiary", "white-list", "activity",
)
OWNER_KEYS = (
    "user_id", "userid", "userId", "customer_id", "customerId", "account_id", "accountId", "wallet_id", "walletId",
    "affiliateProfile.userId", "email", "phone", "kyc", "session", "deposit_address_crypto.address", "address",
)


def truthy_env(name: str, default: str = "false") -> bool:
    return os.getenv(name, default).strip().lower() in {"1", "true", "yes", "on"}


def redact_text(text: Any, limit: int | None = None) -> str:
    s = "" if text is None else str(text)
    s = BEARER_RE.sub("Bearer ***REDACTED***", s)
    s = JWT_RE.sub("***JWT_REDACTED***", s)
    s = re.sub(r"(?i)(authorization|cookie|set-cookie|x-csrf-token|x-xsrf-token|csrf-token|x-auth-token|x-access-token)\s*[:=]\s*([^\n\r]+)", r"\1: ***REDACTED***", s)
    s = re.sub(r"(?i)(access_token|id_token|refresh_token|client_secret|api[_-]?key|password|secret)\s*[:=]\s*['\"]?[^'\"\s,}]+", r"\1=***REDACTED***", s)
    s = COOKIE_PAIR_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}=***REDACTED***" if m.group(2).lower() not in {"lang", "locale"} else m.group(0), s)
    return s[:limit] if limit else s


def redact_obj(obj: Any) -> Any:
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            lk = str(k).lower()
            if lk in SECRET_HEADERS or any(x in lk for x in ("token", "secret", "password", "cookie", "authorization")):
                out[k] = "***REDACTED***"
            else:
                out[k] = redact_obj(v)
        return out
    if isinstance(obj, list):
        return [redact_obj(x) for x in obj]
    if isinstance(obj, str):
        return redact_text(obj)
    return obj


def strip_secret_headers(headers: dict[str, Any] | None) -> dict[str, str]:
    out: dict[str, str] = {}
    for k, v in (headers or {}).items():
        lk = str(k).lower()
        if lk in SECRET_HEADERS or any(x in lk for x in ("authorization", "cookie", "token", "secret")):
            continue
        if str(v).startswith("<") or "REDACT" in str(v).upper():
            continue
        out[str(k)] = str(v)
    return out


def is_high_value_url(url: str) -> bool:
    u = (url or "").lower()
    return any(x in u for x in HIGH_VALUE_ROUTE_MARKERS)


def is_noise_url(url: str) -> bool:
    u = (url or "").lower()
    if is_high_value_url(u):
        return False
    return any(x in u for x in PUBLIC_ROUTE_MARKERS)


def high_value_filter_enabled() -> bool:
    return truthy_env("ALISX_HIGH_VALUE_ONLY", "true") or truthy_env("ALISX_SKIP_LOW_VALUE_ROUTES", "true")


def extract_values_by_key(body: Any, needle_keys: tuple[str, ...] = OWNER_KEYS) -> dict[str, set[str]]:
    found: dict[str, set[str]] = {}
    def walk(x: Any, path: str = "") -> None:
        if isinstance(x, dict):
            for k, v in x.items():
                np = f"{path}.{k}" if path else str(k)
                lk = str(k).lower()
                if any(n.lower().split(".")[-1] == lk for n in needle_keys):
                    if isinstance(v, (str, int, float, bool)):
                        found.setdefault(str(k), set()).add(str(v))
                walk(v, np)
        elif isinstance(x, list):
            for i, v in enumerate(x[:200]):
                walk(v, f"{path}[{i}]")
    walk(body)
    return found


def semantic_owner_diff(control: dict[str, Any], other: dict[str, Any]) -> dict[str, Any]:
    cb = control.get("body") if isinstance(control, dict) else None
    ob = other.get("body") if isinstance(other, dict) else None
    cv = extract_values_by_key(cb)
    ov = extract_values_by_key(ob)
    same_owner_markers: list[str] = []
    different_owner_markers: list[str] = []
    for k in sorted(set(cv) | set(ov)):
        inter = cv.get(k, set()) & ov.get(k, set())
        if inter:
            same_owner_markers.append(f"{k}={sorted(inter)[:3]}")
        if cv.get(k) and ov.get(k) and not inter:
            different_owner_markers.append(f"{k}:control={sorted(cv[k])[:3]} other={sorted(ov[k])[:3]}")
    return {
        "same_owner_markers": same_owner_markers[:20],
        "different_owner_markers": different_owner_markers[:20],
        "same_body_hash": control.get("body_hash") == other.get("body_hash") if isinstance(control, dict) and isinstance(other, dict) else False,
        "same_status": control.get("status") == other.get("status") if isinstance(control, dict) and isinstance(other, dict) else False,
    }


def is_strong_cross_role_proof(control: dict[str, Any], other: dict[str, Any]) -> tuple[bool, str, dict[str, Any]]:
    """Strict proof contract: same private body alone is not enough unless owner markers survive under isolated role session."""
    diff = semantic_owner_diff(control, other)
    sensitive = control.get("sensitive_paths") or []
    has_private = bool(sensitive)
    if other.get("status") != 200:
        return False, f"other_status={other.get('status')}", diff
    if diff["same_owner_markers"] and has_private:
        return True, "same concrete owner/private markers under isolated opposite role", diff
    if diff["same_body_hash"] and has_private and truthy_env("ALISX_ALLOW_SAME_HASH_CONFIRMED", "false"):
        return True, "same private body hash under isolated opposite role", diff
    return False, "no concrete owner marker match under isolated opposite role", diff
