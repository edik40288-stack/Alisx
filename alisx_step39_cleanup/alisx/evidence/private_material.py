from __future__ import annotations

import json
from pathlib import Path
from typing import Any

PRIVATE_HEADER_NAMES = {"authorization", "cookie", "x-csrf-token", "x-xsrf-token", "csrf-token", "x-csrf", "x-xsrf", "x-api-key", "api-key"}
REDACTED_VALUES = {"<REDACTED_TOKEN>", "<REDACTED_COOKIE>", "<PRIVATE_REF>", "***private:cookies_ref***"}


def is_redacted_value(value: Any) -> bool:
    text = str(value or "").strip()
    return text in REDACTED_VALUES or "<REDACTED" in text or text.startswith("***private:")


def materialize_private_envelope(envelope: dict[str, Any], *, base_dir: str | Path | None = None) -> dict[str, Any]:
    """Return an execution-safe envelope with private auth material restored.

    Public/canonical evidence may contain redacted Authorization/Cookie/CSRF values.
    Executors must never send those placeholders.  This resolver overlays private
    headers/body from private_evidence/private_evidence_ref/cookies_ref before live
    replay, while preserving public evidence redaction outside the executor.
    """
    env = dict(envelope or {})
    private = _load_private(env, base_dir=base_dir)
    private_headers = _headers_from_private(private)
    if private_headers:
        headers = dict(env.get("headers") or {})
        for k, v in private_headers.items():
            existing_key = next((hk for hk in headers if hk.lower() == str(k).lower()), k)
            if existing_key not in headers or is_redacted_value(headers.get(existing_key)):
                headers[existing_key] = v
        env["headers"] = headers
        env["private_material_restored"] = True
    if _body_missing(env) and private.get("body") not in (None, "", {}, []):
        env["body"] = private.get("body")
        env["private_body_restored"] = True
    raw_request = private.get("raw_request")
    if isinstance(raw_request, dict):
        raw_headers = ((raw_request.get("request") or raw_request).get("headers") or {}) if isinstance(raw_request.get("request", raw_request), dict) else {}
        if raw_headers:
            headers = dict(env.get("headers") or {})
            for k, v in raw_headers.items():
                if str(k).lower() in PRIVATE_HEADER_NAMES:
                    existing_key = next((hk for hk in headers if hk.lower() == str(k).lower()), k)
                    if existing_key not in headers or is_redacted_value(headers.get(existing_key)):
                        headers[existing_key] = v
            env["headers"] = headers
            env["private_material_restored"] = True
    return env


def _headers_from_private(private: dict[str, Any]) -> dict[str, Any]:
    headers: dict[str, Any] = {}
    for container_key in ("headers", "private_headers", "auth_headers", "sensitive_headers"):
        value = private.get(container_key)
        if isinstance(value, dict):
            headers.update(value)
    if private.get("authorization"):
        headers["Authorization"] = private["authorization"]
    if private.get("cookie"):
        headers["Cookie"] = private["cookie"]
    if private.get("csrf"):
        headers.setdefault("x-csrf-token", private["csrf"])
    return {k: v for k, v in headers.items() if str(k).lower() in PRIVATE_HEADER_NAMES and not is_redacted_value(v)}


def _load_private(env: dict[str, Any], *, base_dir: str | Path | None = None) -> dict[str, Any]:
    private = env.get("private_evidence") or env.get("private_payload") or {}
    if isinstance(private, dict):
        merged = dict(private)
    else:
        merged = {}
    for key in ("private_evidence_ref", "private_ref"):
        ref = env.get(key)
        if not ref:
            continue
        loaded = _read_private_ref(str(ref), base_dir=base_dir)
        if loaded:
            merged.update(loaded)
    return merged


def _read_private_ref(ref: str, *, base_dir: str | Path | None = None) -> dict[str, Any]:
    candidates = []
    p = Path(ref)
    if p.is_absolute():
        candidates.append(p)
    else:
        if base_dir:
            candidates.append(Path(base_dir) / p)
        candidates.append(Path.cwd() / p)
        candidates.append(Path.cwd() / "evidence" / p)
    for candidate in candidates:
        try:
            if candidate.exists() and candidate.is_file():
                data = json.loads(candidate.read_text(encoding="utf-8"))
                return data if isinstance(data, dict) else {}
        except Exception:
            continue
    return {}


def _body_missing(env: dict[str, Any]) -> bool:
    return env.get("body") in (None, "", {}, []) and env.get("json") in (None, "", {}, []) and env.get("data") in (None, "", {}, [])
