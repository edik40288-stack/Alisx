from __future__ import annotations

"""Blind route inference for cross-role replay.

This module is deliberately small and dependency-free because many pipeline
layers need the same answer: two concrete URLs from different accounts must be
paired when they are the same endpoint with different business object values.
It is stricter than a fuzzy matcher and looser than literal path equality.
"""

import hashlib
import json
import math
import re
from typing import Any
from urllib.parse import parse_qsl, urlparse

ID_KEY_RE = re.compile(
    r"(^id$|_id$|Id$|uuid|object|wallet|account|user|owner|quote|template|scope|policy|permission|role|beneficiary|challenge|destination|transaction|withdraw|order|invoice|api[_-]?key|key)",
    re.I,
)
STATIC_SEGMENTS = {"api", "v1", "v2", "v3", "graphql", "rest", "admin", "app", "public", "private", "submit", "confirm", "approve", "create", "update", "delete", "list", "search", "status"}
OBJECT_WORDS = (
    "wallet", "quote", "beneficiary", "challenge", "destination", "account", "user", "owner",
    "template", "scope", "policy", "permission", "role", "transaction", "withdraw", "withdrawal",
    "order", "invoice", "api_key", "apikey", "api-key", "key", "kyc", "case", "intent", "approval", "flow", "request", "session", "profile", "settings", "setting",
)
ROLE_WORDS = {"attacker", "victim", "usera", "userb", "alice", "bob", "owner", "foreign"}


def stable_id(value: Any, prefix: str = "id") -> str:
    return f"{prefix}_{hashlib.sha256(json.dumps(value, sort_keys=True, default=str).encode()).hexdigest()[:16]}"


def looks_like_business_id(value: Any, *, key_hint: str = "") -> bool:
    s = str(value or "").strip()
    kh = str(key_hint or "").lower()
    if len(s) < 3 and not (kh in OBJECT_WORDS or ID_KEY_RE.search(kh)):
        return False
    low = s.lower()
    if low in STATIC_SEGMENTS:
        return False
    if ID_KEY_RE.search(kh) and len(s) >= 1:
        return True
    if kh in OBJECT_WORDS and len(s) >= 1 and re.fullmatch(r"[A-Za-z0-9_-]+", s):
        return True
    if re.fullmatch(r"\d{3,}", s):
        return True
    if re.fullmatch(r"[0-9a-f]{8,}(-[0-9a-f]{4,})*", low):
        return True
    if any(w in low for w in ROLE_WORDS) and ("_" in low or "-" in low):
        return True
    if any(w in low for w in OBJECT_WORDS) and (re.search(r"\d", low) or "_" in low or "-" in low):
        return True
    if re.search(r"(?i)^(w_|q_|key_|tmpl_|tpl_|ben_|chal_|acct_|usr_|wallet_|quote_|api_key_|ak_|kyc_|wd_|tx_|case_|intent_|appr_|flow_)", s):
        return True
    # Empty/minimal accounts often expose opaque business IDs with no semantic
    # prefix (ULID/Base62/hash-like). Treat them as object slots when they carry
    # enough entropy and are not route/static words. This is deliberately based
    # on shape, not on attacker/victim hints, so blind pairing works on sparse
    # targets.
    if looks_like_opaque_id(s):
        return True
    return False


def looks_like_opaque_id(value: Any) -> bool:
    s = str(value or "").strip()
    if len(s) < 10 or len(s) > 160:
        return False
    low = s.lower()
    if low in STATIC_SEGMENTS or low in {"authorization", "bearer", "undefined", "null", "true", "false"}:
        return False
    if "/" in s or " " in s:
        return False
    # UUID, ObjectId, ULID/KSUID/Base62-ish IDs and opaque numeric-letter tokens.
    if re.fullmatch(r"[0-9a-f]{24}", low):
        return True
    if re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", low):
        return True
    if re.fullmatch(r"[0-9A-HJKMNP-TV-Z]{20,32}", s):  # ULID-like, no I/L/O/U
        return True
    if re.fullmatch(r"[A-Za-z0-9_-]{14,80}", s):
        has_alpha = bool(re.search(r"[A-Za-z]", s))
        has_digit = bool(re.search(r"\d", s))
        if has_alpha and has_digit and _shannon_entropy(s) >= 3.0:
            return True
    return False


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq = {ch: s.count(ch) for ch in set(s)}
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in freq.values())


def infer_endpoint_template(url: str) -> str:
    u = urlparse(str(url or ""))
    segs = [s for s in u.path.split("/") if s]
    out: list[str] = []
    for i, seg in enumerate(segs):
        prev = segs[i - 1] if i else ""
        if looks_like_business_id(seg, key_hint=prev):
            name = _placeholder_name(seg, prev)
            out.append("{" + name + "}")
        else:
            out.append(seg)
    # Query keys are part of endpoint identity only by key, not value.
    qkeys = sorted(k for k, _ in parse_qsl(u.query, keep_blank_values=True))
    query_sig = ("?" + "&".join(qkeys)) if qkeys else ""
    host = (u.hostname or "").lower()
    return f"{host}/" + "/".join(out) + query_sig


def route_key(url: str, method: str = "GET") -> str:
    return f"{str(method or 'GET').upper()} {infer_endpoint_template(url)}"


def paired_route_id(url: str, method: str = "GET") -> str:
    return "pair_" + hashlib.sha256(route_key(url, method).encode()).hexdigest()[:16]


def body_shape(value: Any) -> Any:
    if isinstance(value, dict):
        return {str(k): body_shape(v) for k, v in sorted(value.items(), key=lambda kv: str(kv[0]))}
    if isinstance(value, list):
        return [body_shape(value[0])] if value else []
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "bool"
    if isinstance(value, (int, float)):
        return "number"
    return "id" if looks_like_business_id(value) else "str"


def shape_signature(envelope: dict[str, Any]) -> str:
    req = envelope.get("request", envelope) if isinstance(envelope, dict) else {}
    body = req.get("body", envelope.get("body") if isinstance(envelope, dict) else None)
    gql = envelope.get("graphql") if isinstance(envelope, dict) else None
    sig = {"body": body_shape(body), "graphql": body_shape(gql)}
    return hashlib.sha256(json.dumps(sig, sort_keys=True, default=str).encode()).hexdigest()[:12]


def route_family_key(envelope: dict[str, Any]) -> str:
    req = envelope.get("request", envelope)
    return route_key(req.get("url") or envelope.get("url") or "", req.get("method") or envelope.get("method") or "GET")


def _placeholder_name(seg: str, prev: str) -> str:
    low = (prev or seg or "id").lower().replace("-", "_")
    if low.endswith("s") and len(low) > 3:
        low = low[:-1]
    for token in OBJECT_WORDS:
        t = token.replace("-", "_")
        if t in low or t in seg.lower().replace("-", "_"):
            return f"{t}_id" if not t.endswith("id") else t
    return "object_id"
