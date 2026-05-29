from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

from alisx.core.loader import load_dir
from .account_profile import AccountProfile, IdentityLabResult, REQUIRED_ACTORS, infer_profile_from_envelope
from .actor_switcher import build_actor_switch_plans
from .permission_matrix import build_permission_matrix
from .role_catalog import build_role_catalog
from .session_store import build_session_store


def run_identity_lab(input_dir: str | Path = "data/input", reports_dir: str | Path = "data/reports", top: int = 200) -> IdentityLabResult:
    """Build the canonical multi-account lab from captured evidence.

    This layer owns actor_id, role, session, tenant/workspace, email-verification,
    and billing-state context. It is passive: it does not create accounts or send
    requests. Downstream workflow, mutation, executor, replay and proof layers
    consume ``IDENTITY_LAB.json`` instead of recreating identity logic.
    """
    input_dir = Path(input_dir)
    reports_dir = Path(reports_dir)
    reports_dir.mkdir(parents=True, exist_ok=True)
    envs = load_dir(input_dir) if input_dir.exists() else []

    raw_profiles = [infer_profile_from_envelope(env) for env in envs]
    profiles = _merge_profiles(raw_profiles)[: max(1, top)]
    by_request = _profile_by_request(raw_profiles, profiles)
    matrix = build_permission_matrix(envs, by_request)[: max(1, top)]
    role_catalog = build_role_catalog(profiles)
    switch_plans = build_actor_switch_plans(profiles)
    session_summary = build_session_store(profiles)
    session_summary["actor_switch_plans"] = [p.to_dict() for p in switch_plans[:200]]

    missing = [r for r in REQUIRED_ACTORS if r not in {p.role for p in profiles}]
    result = IdentityLabResult(
        generated_at=time.time(),
        layer="identity_lab",
        actor_count=len(profiles),
        required_roles=list(REQUIRED_ACTORS),
        missing_required_roles=missing,
        profiles=profiles,
        permission_matrix=matrix,
        session_summary=session_summary,
        role_catalog=role_catalog,
        next_best_actions=_next_best_actions(profiles, missing, matrix),
    )
    _write(result, reports_dir, by_request)
    return result


def _merge_profiles(raw: list[AccountProfile]) -> list[AccountProfile]:
    merged: dict[str, AccountProfile] = {}
    for p in raw:
        key = p.actor_id
        if key not in merged:
            merged[key] = p
            continue
        cur = merged[key]
        cur.source_request_ids = list(dict.fromkeys(cur.source_request_ids + p.source_request_ids))[:200]
        cur.evidence_sources = list(dict.fromkeys(cur.evidence_sources + p.evidence_sources))[:200]
        cur.labels = sorted(set(cur.labels) | set(p.labels))
        cur.confidence = max(cur.confidence, p.confidence)
        cur.session_cookie = cur.session_cookie or p.session_cookie
        cur.bearer_token = cur.bearer_token or p.bearer_token
        cur.tenant_id = cur.tenant_id or p.tenant_id
        cur.workspace_id = cur.workspace_id or p.workspace_id
        cur.verified_email = cur.verified_email if cur.verified_email is not None else p.verified_email
        cur.billing_state = cur.billing_state if cur.billing_state != "unknown" else p.billing_state
    return sorted(merged.values(), key=lambda p: (p.role, p.account_key))


def _profile_by_request(raw: list[AccountProfile], profiles: list[AccountProfile]) -> dict[str, AccountProfile]:
    canonical = {p.actor_id: p for p in profiles}
    out: dict[str, AccountProfile] = {}
    for p in raw:
        cp = canonical.get(p.actor_id, p)
        for rid in p.source_request_ids:
            out[str(rid)] = cp
    return out


def _next_best_actions(profiles: list[AccountProfile], missing: list[str], matrix: list[Any]) -> list[str]:
    actions = [
        "Use IDENTITY_LAB.json as the only actor/session source for workflow, mutation, executor, replay and proof layers.",
        "Capture paired attacker/victim/owner workflows before promoting access-control findings.",
    ]
    if missing:
        actions.append("Missing lab roles: " + ", ".join(missing[:9]) + ". Add captures for these roles to improve IDOR/BOLA/tenant-boundary coverage.")
    if not any(getattr(m, "boundary_hint", "") == "role_boundary" for m in matrix):
        actions.append("No role-boundary matrix rows yet; capture the same endpoint under at least two roles with different expected permissions.")
    if not any(p.role == "victim" for p in profiles) or not any(p.role == "attacker" for p in profiles):
        actions.append("At minimum, provide attacker and victim sessions so cross-account replay can prove object ownership boundaries.")
    return list(dict.fromkeys(actions))[:8]


def _write(result: IdentityLabResult, reports_dir: Path, by_request: dict[str, AccountProfile]) -> None:
    data = result.to_dict()
    data["profile_by_request"] = {rid: p.actor_id for rid, p in by_request.items()}
    (reports_dir / "IDENTITY_LAB.json").write_text(json.dumps(data, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    (reports_dir / "IDENTITY_LAB.md").write_text(_markdown(data), encoding="utf-8")


def _markdown(data: dict[str, Any]) -> str:
    lines = [
        "# Identity Lab",
        "",
        "Canonical multi-account actor/session layer. It owns actor_id, role, redacted session material, tenant/workspace context, email-verification and billing-state signals.",
        "",
        f"- actors: **{data.get('actor_count', 0)}**",
        f"- missing required roles: **{len(data.get('missing_required_roles') or [])}**",
        f"- permission matrix rows: **{len(data.get('permission_matrix') or [])}**",
        "",
        "## Actors",
    ]
    for p in (data.get("profiles") or [])[:60]:
        lines.append(f"- `{p.get('actor_id')}` role={p.get('role')} tenant={p.get('tenant_id') or '-'} workspace={p.get('workspace_id') or '-'} verified={p.get('verified_email')} billing={p.get('billing_state')} confidence={p.get('confidence')}")
    lines += ["", "## Permission matrix"]
    for row in (data.get("permission_matrix") or [])[:40]:
        lines.append(f"- {row.get('method')} `{row.get('endpoint')}` roles={','.join(row.get('roles_seen') or [])} success={','.join(row.get('success_roles') or [])} denied={','.join(row.get('denied_roles') or [])} hint={row.get('boundary_hint')}")
    lines += ["", "## Missing required roles"]
    for r in data.get("missing_required_roles") or []:
        lines.append(f"- `{r}`")
    lines += ["", "## Next best actions"]
    for a in data.get("next_best_actions") or []:
        lines.append(f"- {a}")
    return "\n".join(lines) + "\n"
