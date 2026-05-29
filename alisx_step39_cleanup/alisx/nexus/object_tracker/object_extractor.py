from __future__ import annotations

import json
import re
from collections.abc import Iterable
from typing import Any
from urllib.parse import parse_qs, urlparse

from alisx.core.models import RequestEnvelope
from .object_model import TRACKED_OBJECT_TYPES, TrackedObject, stable_id

UUID_RE = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.I)
LONG_ID_RE = re.compile(r"\b(?:[a-z]{2,10}[_-])?[A-Za-z0-9][A-Za-z0-9._:-]{5,80}\b")
SENSITIVE_KEY_HINTS = {
    "api_key": ("api_key", "apiKey", "apikey", "client_secret", "secret_key"),
    "token": ("token", "access_token", "refresh_token", "jwt", "bearer"),
    "workspace": ("workspace", "workspace_id", "workspaceId"),
    "project": ("project", "project_id", "projectId"),
    "user": ("user", "user_id", "userId", "account", "account_id", "email"),
    "file": ("file", "file_id", "fileId", "upload", "attachment"),
    "invoice": ("invoice", "invoice_id", "billing"),
    "invite": ("invite", "invitation", "invite_id", "inviteId"),
    "role": ("role", "permission", "member_role"),
    "team": ("team", "team_id", "teamId", "org", "organization"),
    "webhook": ("webhook", "hook", "callback"),
    "export": ("export", "download"),
    "comment": ("comment", "comment_id"),
    "message": ("message", "message_id", "chat"),
}
TENANT_KEYS = {"tenant_id", "tenantId", "org_id", "organizationId", "team_id", "teamId"}
WORKSPACE_KEYS = {"workspace_id", "workspaceId", "workspace"}


def extract_objects_from_envelope(env: RequestEnvelope, actor: dict[str, Any] | None = None) -> list[TrackedObject]:
    actor = actor or {}
    seen: dict[str, TrackedObject] = {}
    for item in _extract_from_url(env.url):
        _add(seen, _make_object(env, item["value"], item["type"], item["source"], actor, item.get("confidence", 0.55)))
    for item in _extract_from_payload(env.body, "request_body"):
        _add(seen, _make_object(env, item["value"], item["type"], item["source"], actor, item.get("confidence", 0.65)))
    for item in _extract_from_payload(env.response_body, "response_body"):
        _add(seen, _make_object(env, item["value"], item["type"], item["source"], actor, item.get("confidence", 0.7)))
    return list(seen.values())


def _make_object(env: RequestEnvelope, value: str, typ: str, source: str, actor: dict[str, Any], confidence: float) -> TrackedObject:
    typ = _normalize_type(typ)
    value = str(value or "").strip()[:180]
    role = str(actor.get("role") or getattr(getattr(env, "role", ""), "value", getattr(env, "role", "")) or "unknown")
    actor_id = str(actor.get("actor_id") or "")
    tenant_id = str(actor.get("tenant_id") or "")
    workspace_id = str(actor.get("workspace_id") or "")
    return TrackedObject(
        object_id=value,
        object_type=typ,
        owner_actor_id=actor_id,
        owner_role=role,
        tenant_id=tenant_id,
        workspace_id=workspace_id,
        visibility=_visibility_from_status(role, env.status),
        lifecycle_state=_state_from_method(env.method, env.status, env.url, env.response_body),
        source_request_ids=[env.stable_id],
        endpoints=[f"{env.method.upper()} {_endpoint_path(env.url)}"],
        roles_seen=[role] if role else [],
        status_codes=[int(env.status)] if isinstance(env.status, int) else [],
        confidence=confidence,
        evidence={"source": source, "url": env.url, "method": env.method, "status": env.status},
    )


def _extract_from_url(url: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    parsed = urlparse(str(url or ""))
    path_parts = [p for p in parsed.path.split("/") if p]
    for i, part in enumerate(path_parts):
        typ = _type_from_path(path_parts, i)
        if _looks_like_id(part):
            out.append({"value": part, "type": typ, "source": "url_path", "confidence": 0.6})
    qs = parse_qs(parsed.query)
    for key, vals in qs.items():
        typ = _type_from_key(key)
        for val in vals[:5]:
            if _looks_like_object_value(val, key):
                out.append({"value": val, "type": typ, "source": f"query:{key}", "confidence": 0.62})
    return out


def _extract_from_payload(payload: Any, source: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for key, val, path in _walk(payload):
        typ = _type_from_key(key or path)
        if isinstance(val, (str, int, float)):
            sval = str(val)
            if _looks_like_object_value(sval, key):
                out.append({"value": sval, "type": typ, "source": f"{source}:{path}", "confidence": 0.7 if key else 0.5})
        elif isinstance(val, dict):
            id_val = _first_id_like(val)
            if id_val:
                out.append({"value": id_val, "type": _type_from_key(key or path), "source": f"{source}:{path}", "confidence": 0.72})
    return out


def _walk(value: Any, prefix: str = "", parent_key: str = "") -> Iterable[tuple[str, Any, str]]:
    if isinstance(value, dict):
        for k, v in value.items():
            key = str(k)
            path = f"{prefix}.{key}" if prefix else key
            yield key, v, path
            if isinstance(v, (dict, list)):
                yield from _walk(v, path, key)
    elif isinstance(value, list):
        for i, v in enumerate(value[:40]):
            path = f"{prefix}[{i}]" if prefix else f"[{i}]"
            yield parent_key, v, path
            if isinstance(v, (dict, list)):
                yield from _walk(v, path, parent_key)


def _first_id_like(obj: dict[str, Any]) -> str:
    for key in ("id", "uuid", "object_id", "objectId", "key"):
        val = obj.get(key)
        if val and _looks_like_object_value(str(val), key):
            return str(val)
    return ""


def _type_from_path(parts: list[str], index: int) -> str:
    prev = parts[index - 1].lower() if index > 0 else ""
    cur = parts[index].lower() if index < len(parts) else ""
    for typ, hints in SENSITIVE_KEY_HINTS.items():
        if any(h.lower().rstrip("s") in {prev.rstrip("s"), cur.rstrip("s")} for h in hints):
            return typ
    return "object"


def _type_from_key(key: str) -> str:
    low = str(key or "").lower()
    for typ, hints in SENSITIVE_KEY_HINTS.items():
        if any(h.lower() in low for h in hints):
            return typ
    return "object"


def _normalize_type(typ: str) -> str:
    typ = str(typ or "object").lower().replace("-", "_")
    if typ == "apikey":
        typ = "api_key"
    return typ if typ in set(TRACKED_OBJECT_TYPES) else (typ if typ != "object" else "object")


def _looks_like_id(value: str) -> bool:
    value = str(value or "")
    return bool(UUID_RE.search(value) or value.isdigit() and len(value) >= 4 or (len(value) >= 8 and any(c.isdigit() for c in value)))


def _looks_like_object_value(value: str, key: str = "") -> bool:
    value = str(value or "").strip()
    if not value or len(value) > 220:
        return False
    low_key = str(key or "").lower()
    if low_key in {"email", "name", "title", "description", "error", "message"} and "id" not in low_key and low_key not in {"email"}:
        return False
    if "email" in low_key and "@" in value:
        return True
    if any(h.lower() in low_key for hints in SENSITIVE_KEY_HINTS.values() for h in hints):
        return True
    return bool(UUID_RE.search(value) or LONG_ID_RE.fullmatch(value) and any(ch.isdigit() for ch in value))


def _visibility_from_status(role: str, status: int | None) -> str:
    if status in {401, 403, 404}:
        return "denied"
    if status is not None and 200 <= int(status) < 300:
        return "visible_to_" + (role or "unknown")
    return "unknown"


def _state_from_method(method: str, status: int | None, url: str, body: Any) -> str:
    method = str(method or "GET").upper()
    text = _json_blob(body).lower() + " " + str(url).lower()
    if "deleted" in text or method == "DELETE":
        return "deleted" if status and int(status) < 400 else "delete_attempted"
    if "expired" in text or "revoked" in text:
        return "expired_or_revoked"
    if "pending" in text or "processing" in text:
        return "pending_or_processing"
    if method == "POST" and status and 200 <= int(status) < 300:
        return "created_or_submitted"
    if method in {"PUT", "PATCH"} and status and 200 <= int(status) < 300:
        return "updated"
    if method == "GET" and status and 200 <= int(status) < 300:
        return "readable"
    return "observed"


def _endpoint_path(url: str) -> str:
    parsed = urlparse(str(url or ""))
    return parsed.path or "/"


def _json_blob(value: Any) -> str:
    try:
        return json.dumps(value, ensure_ascii=False, default=str)
    except Exception:
        return str(value)


def _add(seen: dict[str, TrackedObject], obj: TrackedObject) -> None:
    key = obj.object_key
    if key not in seen:
        seen[key] = obj
        return
    cur = seen[key]
    cur.source_request_ids = list(dict.fromkeys(cur.source_request_ids + obj.source_request_ids))[:200]
    cur.endpoints = list(dict.fromkeys(cur.endpoints + obj.endpoints))[:200]
    cur.roles_seen = sorted(set(cur.roles_seen) | set(obj.roles_seen))
    cur.status_codes = sorted(set(cur.status_codes) | set(obj.status_codes))
    cur.confidence = max(cur.confidence, obj.confidence)
    cur.owner_actor_id = cur.owner_actor_id or obj.owner_actor_id
    cur.owner_role = cur.owner_role if cur.owner_role != "unknown" else obj.owner_role
    cur.tenant_id = cur.tenant_id or obj.tenant_id
    cur.workspace_id = cur.workspace_id or obj.workspace_id
