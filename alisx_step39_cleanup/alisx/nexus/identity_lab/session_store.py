from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

from .account_profile import AccountProfile


@dataclass(slots=True)
class SessionRecord:
    actor_id: str
    role: str
    has_session_cookie: bool
    has_bearer_token: bool
    tenant_id: str = ""
    workspace_id: str = ""
    verified_email: bool | None = None
    billing_state: str = "unknown"
    source_request_ids: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def build_session_store(profiles: list[AccountProfile]) -> dict[str, Any]:
    records = [
        SessionRecord(
            actor_id=p.actor_id,
            role=p.role,
            has_session_cookie=bool(p.session_cookie),
            has_bearer_token=bool(p.bearer_token),
            tenant_id=p.tenant_id,
            workspace_id=p.workspace_id,
            verified_email=p.verified_email,
            billing_state=p.billing_state,
            source_request_ids=p.source_request_ids[:20],
        )
        for p in profiles
    ]
    return {
        "session_count": len(records),
        "authenticated_count": sum(1 for r in records if r.has_session_cookie or r.has_bearer_token),
        "roles_with_sessions": sorted({r.role for r in records if r.has_session_cookie or r.has_bearer_token}),
        "records": [r.to_dict() for r in records],
    }
