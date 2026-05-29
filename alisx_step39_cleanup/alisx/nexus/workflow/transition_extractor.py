from __future__ import annotations

import hashlib
import json
import re
from typing import Any
from urllib.parse import parse_qs, urlparse

from alisx.analyzers.capabilities import normalize_endpoint
from alisx.core.models import RequestEnvelope
from .state_model import WorkflowAction, WorkflowState

SENSITIVE_OBJECT_WORDS = ("workspace", "project", "team", "member", "invoice", "billing", "file", "upload", "admin", "role", "report", "export")
UUID_RE = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.I)
ID_RE = re.compile(r"\b(?:id|userId|user_id|workspaceId|projectId|teamId|ownerId|fileId|inviteId|token)\b", re.I)
EMAIL_RE = re.compile(r"[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}", re.I)
INVITE_TOKEN_RE = re.compile(r"(?:invite|invitation|token|code)[=/:-]([A-Za-z0-9._-]{6,})", re.I)

ACTION_PATTERNS: tuple[tuple[str, tuple[str, ...]], ...] = (
    # Keep specific workflow operations before broad object words like
    # "workspace"/"project" so Workflow Capture v2 records business intent.
    ("signup", ("signup", "register", "create-account", "users")),
    ("email_verification", ("verify", "verification", "confirm-email", "email-confirm")),
    ("oauth", ("oauth", "authorize", "callback", "idpresponse", "sso")),
    ("accept_invite", ("accept-invite", "invite/accept", "invitation/accept", "join")),
    ("invite_user", ("invite", "invitation", "members/invite", "team/invite")),
    ("change_role", ("role", "permission", "permissions", "promote", "demote", "admin")),
    ("billing", ("billing", "subscription", "checkout", "invoice", "payment", "plan")),
    ("upload_file", ("upload", "file", "media", "attachment", "multipart")),
    ("publish_object", ("publish", "share", "public", "release", "export")),
    ("create_workspace", ("workspace", "organization", "tenant", "project/create", "teams")),
    ("access_object", ("download", "view", "object", "workspace", "project", "file", "report", "members")),
)

STATE_PATTERNS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("user_logged_out", ("login", "logout", "anonymous", "signin", "signup")),
    ("oauth_started", ("oauth", "authorize", "callback", "sso", "idpresponse")),
    ("email_unverified", ("unverified", "verify email", "email verification", "not verified", "pending verification")),
    ("user_logged_in", ("authorization", "bearer", "session", "dashboard", "csrf", "logout")),
    ("workspace_owner", ("owner", "workspace", "organization", "tenant", "admin")),
    ("invited_member", ("invited", "invitation", "member", "join")),
    ("billing_pending", ("billing", "invoice", "checkout", "payment", "subscription", "pending")),
    ("upload_processing", ("upload", "processing", "media", "attachment", "file")),
    ("object_visible", ("download", "view", "report", "export", "file", "members", "workspace")),
)

PREREQUISITES: dict[str, tuple[str, ...]] = {
    "email_verification": ("user_logged_out", "oauth_started"),
    "create_workspace": ("user_logged_in",),
    "invite_user": ("workspace_owner",),
    "accept_invite": ("email_unverified", "user_logged_in"),
    "change_role": ("workspace_owner",),
    "billing": ("workspace_owner", "user_logged_in"),
    "upload_file": ("user_logged_in",),
    "publish_object": ("upload_processing", "workspace_owner"),
    "access_object": ("user_logged_in", "invited_member", "workspace_owner"),
}


def role_of(env: RequestEnvelope) -> str:
    role = getattr(env, "role", "unknown")
    return getattr(role, "value", str(role)) or "unknown"


def envelope_blob(env: RequestEnvelope) -> str:
    parts: list[str] = [str(env.url), str(env.method), str(env.status or "")]
    for item in (env.headers, env.body, env.response_body):
        try:
            parts.append(json.dumps(item, ensure_ascii=False, default=str))
        except Exception:
            parts.append(str(item))
    return " ".join(parts)[:40000]


def account_key(env: RequestEnvelope) -> str:
    role = role_of(env)
    text = envelope_blob(env)
    email = EMAIL_RE.search(text)
    if email:
        return f"{role}:{email.group(0).lower()}"
    tokenish = hashlib.sha256((str(env.headers.get("authorization") or env.headers.get("Authorization") or "") + role).encode()).hexdigest()[:8]
    return f"{role}:{tokenish}"


def endpoint_of(env: RequestEnvelope) -> str:
    return f"{env.method.upper()} {normalize_endpoint(env.url)}"


def extract_object_refs(env: RequestEnvelope) -> list[str]:
    refs: list[str] = []
    parsed = urlparse(env.url)
    qs = parse_qs(parsed.query)
    for value in UUID_RE.findall(env.url):
        refs.append(f"uuid:{value}")
    for key, values in qs.items():
        if ID_RE.search(key):
            for value in values[:3]:
                refs.append(f"{key}:{value}")
    for raw in (env.body, env.response_body):
        if isinstance(raw, dict):
            for key, value in _walk_dict(raw):
                if ID_RE.search(str(key)) and value not in (None, ""):
                    refs.append(f"{key}:{str(value)[:80]}")
        else:
            text = str(raw or "")
            for value in UUID_RE.findall(text):
                refs.append(f"uuid:{value}")
    return list(dict.fromkeys(refs))[:20]


def _walk_dict(obj: Any, prefix: str = ""):
    if isinstance(obj, dict):
        for k, v in obj.items():
            key = f"{prefix}.{k}" if prefix else str(k)
            if isinstance(v, dict):
                yield from _walk_dict(v, key)
            elif isinstance(v, list):
                for i, item in enumerate(v[:10]):
                    yield from _walk_dict(item, f"{key}[{i}]") if isinstance(item, dict) else [(key, item)]
            else:
                yield key, v


def infer_action_type(env: RequestEnvelope) -> str:
    text = envelope_blob(env).lower()
    method = env.method.upper()
    for action, words in ACTION_PATTERNS:
        if any(w in text for w in words):
            if action == "create_workspace" and method == "GET":
                continue
            return action
    if method in {"POST", "PUT", "PATCH", "DELETE"}:
        return "state_change"
    return "access_object" if any(w in text for w in SENSITIVE_OBJECT_WORDS) else "read"


def infer_states(env: RequestEnvelope) -> list[str]:
    text = envelope_blob(env).lower()
    states: list[str] = []
    if role_of(env) == "anonymous" or env.status in {401, 403}:
        states.append("user_logged_out")
    if _has_auth(env):
        states.append("user_logged_in")
    for state, words in STATE_PATTERNS:
        if any(w in text for w in words):
            states.append(state)
    if env.method.upper() in {"POST", "PUT", "PATCH"} and 200 <= int(env.status or 0) < 400:
        action = infer_action_type(env)
        if action == "create_workspace": states.append("workspace_owner")
        if action == "invite_user": states.append("workspace_owner")
        if action == "accept_invite": states.append("invited_member")
        if action == "billing": states.append("billing_pending")
        if action == "upload_file": states.append("upload_processing")
        if action == "publish_object": states.append("object_visible")
    return list(dict.fromkeys(states or ["unknown"]))


def _has_auth(env: RequestEnvelope) -> bool:
    headers = {str(k).lower(): str(v).lower() for k, v in (env.headers or {}).items()}
    return any(k in headers for k in ("authorization", "cookie", "x-csrf-token", "x-xsrf-token"))


def extract_actions(envs: list[RequestEnvelope]) -> list[WorkflowAction]:
    actions: list[WorkflowAction] = []
    for idx, env in enumerate(_ordered(envs)):
        states = infer_states(env)
        action_type = infer_action_type(env)
        markers = []
        text = envelope_blob(env).lower()
        if any(x in text for x in ("disabled", "readonly", "hidden", "forbidden", "not allowed")):
            markers.append("gate_or_frontend_constraint_marker")
        if INVITE_TOKEN_RE.search(env.url) or INVITE_TOKEN_RE.search(str(env.body or "")):
            markers.append("invite_token_marker")
        if action_type in PREREQUISITES:
            markers.append("prerequisite_bound_action")
        actions.append(WorkflowAction(
            action_id=f"workflow_action_{len(actions)+1:04d}",
            action_type=action_type,
            method=env.method.upper(),
            endpoint=endpoint_of(env),
            role=role_of(env),
            account_key=account_key(env),
            request_id=getattr(env, "stable_id", f"req_{idx}"),
            source=str(getattr(env, "source", "")),
            status=int(env.status) if env.status is not None else None,
            object_refs=extract_object_refs(env),
            state_before=states[0] if states else "unknown",
            state_after=states[-1] if states else "unknown",
            markers=markers,
            index=idx,
        ))
    return actions


def extract_states(actions: list[WorkflowAction]) -> list[WorkflowState]:
    by_key: dict[tuple[str, str, str], dict[str, Any]] = {}
    for act in actions:
        for sid in (act.state_before, act.state_after):
            key = (sid, act.role, act.account_key)
            row = by_key.setdefault(key, {"markers": set(), "endpoints": set(), "count": 0})
            row["count"] += 1
            row["endpoints"].add(act.endpoint)
            row["markers"].update(act.markers)
    states: list[WorkflowState] = []
    for (sid, role, acct), row in by_key.items():
        confidence = min(0.95, 0.45 + 0.08 * int(row["count"]))
        states.append(WorkflowState(sid, role, acct, sorted(row["markers"]), sorted(row["endpoints"], key=len)[:12], confidence))
    states.sort(key=lambda s: (s.role, s.account_key, s.state_id))
    return states


def _ordered(envs: list[RequestEnvelope]) -> list[RequestEnvelope]:
    def key(env: RequestEnvelope):
        return (str(getattr(env, "captured_at", "") or ""), str(getattr(env, "source", "")))
    return sorted(envs, key=key)
