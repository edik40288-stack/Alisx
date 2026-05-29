from __future__ import annotations

import re
from typing import Any
from .runtime_schema import RuntimeSignal, make_signal, stable_hash

SECRET_KEY_RE = re.compile(r"(token|jwt|secret|session|auth|key|csrf|refresh|access)", re.I)
ROLE_KEY_RE = re.compile(r"(role|admin|permission|scope|tenant|workspace|org)", re.I)


def analyze_storage(events: list[dict[str, Any]], snapshots: list[dict[str, Any]] | None = None) -> list[RuntimeSignal]:
    out: list[RuntimeSignal] = []
    seen: set[str] = set()
    for e in events:
        if e.get("type") not in {"storage_set", "storage_remove"}:
            continue
        data = e.get("data") or {}
        if not isinstance(data, dict):
            data = {}
        key = str(data.get("key") or "")
        if not key:
            continue
        secret = bool(SECRET_KEY_RE.search(key))
        role = bool(ROLE_KEY_RE.search(key))
        if not (secret or role):
            continue
        sid = stable_hash({"store": data.get("store"), "key": key, "type": e.get("type")})
        if sid in seen:
            continue
        seen.add(sid)
        out.append(make_signal(
            "token_storage" if secret else "client_role_storage",
            "storage_diff",
            f"Frontend storage changed security-relevant key `{key}`.",
            confidence=0.72 if secret else 0.58,
            severity_hint="medium" if secret else "low",
            evidence={"store": data.get("store"), "key": key, "event_type": e.get("type"), "value_preview": data.get("valuePreview"), "page_url": e.get("url")},
            next_action="Check whether backend trusts this client-side value; compare with Workflow role matrix and Proof Core evidence requirements.",
        ))
    return out
