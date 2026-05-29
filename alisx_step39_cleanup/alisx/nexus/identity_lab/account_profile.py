from __future__ import annotations

"""Canonical identity/actor profile model for ALISX.

This package owns multi-account actor/session context.  Older account-state
modules may still produce auxiliary summaries, but workflow, mutation, executor,
and proof layers should consume ``IDENTITY_LAB.json`` instead of inventing their
own actor catalogues.
"""

from dataclasses import asdict, dataclass, field
from typing import Any
import hashlib
import json
import re
from urllib.parse import parse_qs, urlparse

EMAIL_RE = re.compile(r"[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}", re.I)
BEARER_RE = re.compile(r"bearer\s+([A-Za-z0-9._\-~+/=]{8,})", re.I)
SESSION_KEY_RE = re.compile(r"(?:session|sid|connect\.sid|auth|token|jwt|access)[^=]*=([^;\s]+)", re.I)
TENANT_KEYS = ("tenant_id", "tenantId", "workspace_id", "workspaceId", "org_id", "organizationId", "team_id", "teamId")
ROLE_WORDS = {
    "owner": ("owner", "workspace_owner", "organization owner"),
    "admin-like": ("admin", "administrator", "superuser", "root"),
    "member": ("member", "collaborator"),
    "invited": ("invited", "pending invite", "invitation"),
    "expired": ("expired", "revoked", "disabled", "inactive"),
    "billing-limited": ("billing_failed", "past_due", "trial_expired", "payment required", "billing-limited"),
    "anonymous": ("anonymous", "logged_out", "unauthenticated"),
    "victim": ("victim",),
    "attacker": ("attacker", "kraeved"),
}

REQUIRED_ACTORS = ("anonymous", "attacker", "victim", "member", "owner", "admin-like", "invited", "expired", "billing-limited")


@dataclass(slots=True)
class AccountProfile:
    actor_id: str
    role: str
    account_key: str
    session_cookie: str = ""
    bearer_token: str = ""
    tenant_id: str = ""
    workspace_id: str = ""
    verified_email: bool | None = None
    billing_state: str = "unknown"
    source_request_ids: list[str] = field(default_factory=list)
    evidence_sources: list[str] = field(default_factory=list)
    confidence: float = 0.5
    labels: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class IdentityLabResult:
    generated_at: float
    layer: str
    actor_count: int
    required_roles: list[str]
    missing_required_roles: list[str]
    profiles: list[AccountProfile]
    permission_matrix: list[Any]
    session_summary: dict[str, Any]
    role_catalog: dict[str, Any]
    next_best_actions: list[str]

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["profiles"] = [p.to_dict() if hasattr(p, "to_dict") else p for p in self.profiles]
        data["permission_matrix"] = [p.to_dict() if hasattr(p, "to_dict") else p for p in self.permission_matrix]
        return data


def redacted(value: str, keep: int = 6) -> str:
    if not value:
        return ""
    value = str(value)
    digest = hashlib.sha256(value.encode()).hexdigest()[:12]
    return f"redacted:{value[:keep]}…:{digest}"


def stable_actor_id(role: str, account_key: str, tenant_id: str = "", workspace_id: str = "") -> str:
    raw = json.dumps({"role": role, "account_key": account_key, "tenant_id": tenant_id, "workspace_id": workspace_id}, sort_keys=True, ensure_ascii=False)
    return "actor_" + hashlib.sha256(raw.encode()).hexdigest()[:16]


def infer_profile_from_envelope(env: Any) -> AccountProfile:
    text = _blob(env)
    headers = {str(k).lower(): str(v) for k, v in (getattr(env, "headers", {}) or {}).items()}
    role = infer_role(env, text)
    email = _first_email(text)
    bearer = _bearer(headers, text)
    cookie = headers.get("cookie", "")
    session_cookie = _session_cookie(cookie)
    tenant_id, workspace_id = _tenant_workspace(env, text)
    verified = _verified_email(text, role)
    billing = _billing_state(text, role)
    account_key = _account_key(role, email, bearer, session_cookie, tenant_id, workspace_id)
    actor_id = stable_actor_id(role, account_key, tenant_id, workspace_id)
    labels = sorted({role, *(w for w, keys in ROLE_WORDS.items() if any(k in text.lower() for k in keys))})
    return AccountProfile(
        actor_id=actor_id,
        role=role,
        account_key=account_key,
        session_cookie=redacted(session_cookie),
        bearer_token=redacted(bearer),
        tenant_id=tenant_id,
        workspace_id=workspace_id,
        verified_email=verified,
        billing_state=billing,
        source_request_ids=[str(getattr(env, "stable_id", ""))] if getattr(env, "stable_id", "") else [],
        evidence_sources=[str(getattr(env, "source", ""))] if getattr(env, "source", "") else [],
        confidence=_confidence(role, bearer, session_cookie, tenant_id, workspace_id),
        labels=labels,
        metadata={"status_seen": getattr(env, "status", None), "method_seen": getattr(env, "method", "GET")},
    )


def infer_role(env: Any, text: str = "") -> str:
    raw_role = getattr(getattr(env, "role", "unknown"), "value", getattr(env, "role", "unknown"))
    raw_role = str(raw_role or "unknown").lower()
    lowered = (text or "").lower()
    status = getattr(env, "status", None)
    headers = {str(k).lower(): str(v).lower() for k, v in (getattr(env, "headers", {}) or {}).items()}
    if raw_role in {"attacker", "victim", "anonymous"}:
        return raw_role
    for role, words in ROLE_WORDS.items():
        if any(w in lowered for w in words):
            return role
    if status in {401, 403} and not any(k in headers for k in ("authorization", "cookie")):
        return "anonymous"
    if "authorization" in headers or "cookie" in headers:
        return "member"
    return raw_role if raw_role and raw_role != "unknown" else "unknown"


def _blob(env: Any) -> str:
    parts = [str(getattr(env, "url", "")), str(getattr(env, "method", "")), str(getattr(env, "status", ""))]
    for item in (getattr(env, "headers", {}) or {}, getattr(env, "body", None), getattr(env, "response_body", None)):
        try:
            parts.append(json.dumps(item, ensure_ascii=False, default=str))
        except Exception:
            parts.append(str(item))
    return " ".join(parts)[:60000]


def _first_email(text: str) -> str:
    m = EMAIL_RE.search(text or "")
    return m.group(0).lower() if m else ""


def _bearer(headers: dict[str, str], text: str) -> str:
    auth = headers.get("authorization", "")
    m = BEARER_RE.search(auth) or BEARER_RE.search(text or "")
    return m.group(1) if m else ""


def _session_cookie(cookie: str) -> str:
    if not cookie:
        return ""
    m = SESSION_KEY_RE.search(cookie)
    if m:
        return m.group(1)
    return cookie[:120]


def _tenant_workspace(env: Any, text: str) -> tuple[str, str]:
    url = str(getattr(env, "url", "") or "")
    qs = parse_qs(urlparse(url).query)
    tenant = ""
    workspace = ""
    for key in TENANT_KEYS:
        vals = qs.get(key) or qs.get(key.lower())
        if vals:
            if "workspace" in key.lower():
                workspace = str(vals[0])[:80]
            else:
                tenant = str(vals[0])[:80]
    for key in TENANT_KEYS:
        if tenant and workspace:
            break
        pat = re.compile(rf'"?{re.escape(key)}"?\s*[:=]\s*"?([A-Za-z0-9._:-]{{2,80}})', re.I)
        m = pat.search(text or "")
        if not m:
            continue
        if "workspace" in key.lower():
            workspace = workspace or m.group(1)
        else:
            tenant = tenant or m.group(1)
    return tenant, workspace


def _verified_email(text: str, role: str) -> bool | None:
    lowered = (text or "").lower()
    if "unverified" in lowered or "verify email" in lowered or role == "invited":
        return False
    if "verified" in lowered or "email_confirmed" in lowered or role in {"owner", "member", "admin-like", "attacker", "victim"}:
        return True
    return None


def _billing_state(text: str, role: str) -> str:
    lowered = (text or "").lower()
    if role == "billing-limited" or any(x in lowered for x in ("past_due", "trial_expired", "payment required", "billing_failed")):
        return "limited"
    if any(x in lowered for x in ("paid", "active subscription", "subscription_active", "plan")):
        return "active"
    return "unknown"


def _account_key(role: str, email: str, bearer: str, session_cookie: str, tenant: str, workspace: str) -> str:
    if email:
        return f"{role}:{email}"
    token = bearer or session_cookie or f"{tenant}:{workspace}"
    if token:
        return f"{role}:" + hashlib.sha256(token.encode()).hexdigest()[:12]
    return f"{role}:unknown"


def _confidence(role: str, bearer: str, session_cookie: str, tenant: str, workspace: str) -> float:
    score = 0.35
    if role != "unknown": score += 0.2
    if bearer or session_cookie: score += 0.2
    if tenant or workspace: score += 0.12
    return min(0.95, score)
