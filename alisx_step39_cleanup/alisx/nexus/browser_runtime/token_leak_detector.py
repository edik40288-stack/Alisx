from __future__ import annotations

import hashlib
import re
from typing import Any

from .runtime_schema import RuntimeSignal, make_signal

_TOKEN_HINTS = re.compile(r"(access[_-]?token|refresh[_-]?token|id[_-]?token|jwt|bearer|authorization|api[_-]?key|secret|session)", re.I)
_JWT = re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}")
_HIGH_ENTROPY = re.compile(r"[A-Za-z0-9_\-]{32,}")


def detect_token_leaks(runtime_events: list[dict[str, Any]], storage_snapshots: list[dict[str, Any]] | None = None, top: int = 100) -> list[RuntimeSignal]:
    out: list[RuntimeSignal] = []
    seen: set[str] = set()
    sources: list[tuple[str, Any]] = [("event", e) for e in runtime_events]
    sources.extend(("storage_snapshot", s) for s in (storage_snapshots or []))
    for source, value in sources:
        text = _stringify(value)
        if not text:
            continue
        if not (_TOKEN_HINTS.search(text) or _JWT.search(text)):
            continue
        matches = _token_matches(text)
        key = f"{source}:{matches.get('token_sha256','')}:{matches.get('hint','')}:{text[:80]}"
        if key in seen:
            continue
        seen.add(key)
        out.append(make_signal(
            "token_exposure_signal",
            "browser_runtime.token_leak_detector",
            f"Potential token or credential material referenced in browser runtime {source}.",
            confidence=matches.get("confidence", 0.55),
            severity_hint="high" if matches.get("jwt_like") or matches.get("token_sha256") else "medium",
            evidence={
                "source": source,
                "event_type": value.get("type") if isinstance(value, dict) else None,
                "hint": matches.get("hint"),
                "jwt_like": matches.get("jwt_like", False),
                "token_sha256": matches.get("token_sha256"),
                "preview_redacted": _redact(text[:500]),
            },
            next_action="Treat as a leak hint only; Proof Core must confirm scope, actor, impact and replayability without exposing raw secrets.",
        ))
        if len(out) >= top:
            return out
    return out


def _token_matches(text: str) -> dict[str, Any]:
    jwt = _JWT.search(text)
    entropy = _HIGH_ENTROPY.search(text)
    hint = _TOKEN_HINTS.search(text)
    raw = jwt.group(0) if jwt else (entropy.group(0) if entropy else "")
    return {
        "hint": hint.group(0) if hint else None,
        "jwt_like": bool(jwt),
        "token_sha256": hashlib.sha256(raw.encode("utf-8")).hexdigest() if raw else None,
        "confidence": 0.82 if jwt else (0.68 if entropy and hint else 0.55),
    }


def _stringify(value: Any) -> str:
    if isinstance(value, dict):
        return " ".join(f"{k}={_stringify(v)}" for k, v in value.items())
    if isinstance(value, list):
        return " ".join(_stringify(v) for v in value)
    return str(value or "")


def redact_sensitive_text(text: str) -> str:
    return _redact(text)


def _redact(text: str) -> str:
    text = _JWT.sub("<JWT_REDACTED>", text)
    text = re.sub(r"(?i)(access[_-]?token|refresh[_-]?token|id[_-]?token|api[_-]?key|secret|authorization|bearer)([^\s,&;:=]{0,12})[:= ]+([^\s,&;]+)", r"\1\2=<REDACTED>", text)
    return text
