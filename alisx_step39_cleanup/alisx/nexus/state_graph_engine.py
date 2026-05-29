from __future__ import annotations

"""State Graph Engine.

Builds a state-transition model from captured traffic and existing reports. This
is deliberately not another top-level brain. It gives the existing control brain,
semantic cortex and boundary ladder a stronger substrate than endpoint lists:

    identity/auth state -> session state -> account/profile state -> KYC gate
    -> wallet/accounting capability -> transaction/withdraw/deposit boundary

It is safe-by-design: it reads captured evidence and reports only. It does not
submit requests, mutate state, or cross confirmation boundaries.
"""

import json
import re
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from alisx.analyzers.capabilities import normalize_endpoint
from alisx.core.loader import load_dir
from alisx.core.env_policy import lab_max_power_enabled

STATE_ORDER = [
    "anonymous",
    "oauth_started",
    "authenticated",
    "session_bootstrapped",
    "profile_initialized",
    "pre_kyc",
    "kyc_pending",
    "kyc_verified_or_unknown",
    "wallet_visible",
    "deposit_visible",
    "withdraw_visible",
    "transaction_history_visible",
    "invoice_draft",
    "invoice_review",
    "invoice_canceled",
    "invoice_paid",
    "invoice_refund",
    "invoice_reopen",
    "affiliate_visible",
    "security_controls_visible",
]

STATE_PATTERNS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("oauth_started", ("oauth", "idpresponse", "accounts.google", "token")),
    ("authenticated", ("dashboard", "logout", "refresh", "authorization", "bearer")),
    ("session_bootstrapped", ("session", "sessions", "validate", "device", "csrf")),
    ("profile_initialized", ("profile", "settings", "account", "accounts/activity", "userinfo")),
    ("pre_kyc", ("signup", "unverified", "verification", "verify", "pre-kyc", "pre_kyc", "restricted")),
    ("kyc_pending", ("kyc", "identity", "pending", "document", "selfie", "applicant")),
    ("kyc_verified_or_unknown", ("verified", "approved", "level", "tier", "limit")),
    ("wallet_visible", ("wallet", "balance", "white-list", "whitelist", "asset", "crypto")),
    ("deposit_visible", ("deposit", "address", "network")),
    ("withdraw_visible", ("withdraw", "beneficiary", "payout", "withdrawal")),
    ("transaction_history_visible", ("transaction", "history", "orders", "activity")),
    ("invoice_draft", ("invoice", "invoices", "draft")),
    ("invoice_review", ("invoice", "review", "debug-preview", "debug_preview")),
    ("invoice_canceled", ("invoice", "cancel", "canceled", "cancelled")),
    ("invoice_paid", ("invoice", "paid", "pay", "payment")),
    ("invoice_refund", ("invoice", "refund", "refunded")),
    ("invoice_reopen", ("invoice", "reopen", "reopened")),
    ("affiliate_visible", ("affiliate", "referral", "commission", "stats")),
    ("security_controls_visible", ("password", "2fa", "mfa", "security", "api key", "apikey", "token scopes")),
)

GATE_MARKERS = ("403", "401", "forbidden", "unauthorized", "not verified", "kyc", "restricted", "disabled", "limit", "pending", "not allowed", "requires")
OWNER_RE = re.compile(r"\b(userId|user_id|accountId|account_id|ownerId|owner_id|profileId|customerId|clientId|sub|email|phone)\b", re.I)
UUID_RE = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.I)


def _read_json(path: Path, default: Any) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return default


def _role(env: Any) -> str:
    r = getattr(env, "role", "unknown")
    return getattr(r, "value", str(r)) or "unknown"


def _blob(env: Any) -> str:
    parts = [str(getattr(env, "url", "") or ""), str(getattr(env, "method", "") or ""), str(getattr(env, "status", "") or "")]
    for v in (getattr(env, "body", None), getattr(env, "response_body", None), getattr(env, "headers", None)):
        try:
            parts.append(json.dumps(v, ensure_ascii=False, default=str))
        except Exception:
            parts.append(str(v))
    return " ".join(parts)[:20000]


def _states_for(text: str) -> set[str]:
    low = text.lower()
    out: set[str] = set()
    for state, words in STATE_PATTERNS:
        if any(w in low for w in words):
            out.add(state)
    if not out and ("login" in low or "signup" in low):
        out.add("anonymous")
    return out


def _criticality(state: str) -> int:
    weights = {
        "withdraw_visible": 100,
        "wallet_visible": 96,
        "deposit_visible": 88,
        "kyc_pending": 86,
        "kyc_verified_or_unknown": 84,
        "transaction_history_visible": 82,
        "invoice_reopen": 96,
        "invoice_refund": 94,
        "invoice_paid": 92,
        "invoice_canceled": 90,
        "invoice_review": 86,
        "invoice_draft": 82,
        "security_controls_visible": 80,
        "session_bootstrapped": 76,
        "profile_initialized": 70,
        "affiliate_visible": 66,
        "pre_kyc": 64,
        "authenticated": 60,
        "oauth_started": 48,
        "anonymous": 20,
    }
    return weights.get(state, 40)


@dataclass
class StateNode:
    state_id: str
    roles: list[str] = field(default_factory=list)
    endpoints: list[str] = field(default_factory=list)
    markers: list[str] = field(default_factory=list)
    owner_marker_count: int = 0
    uuid_count: int = 0
    criticality: int = 0


@dataclass
class StateTransition:
    transition_id: str
    source: str
    target: str
    roles: list[str]
    evidence_endpoints: list[str]
    risk: str
    hypothesis: str
    priority: int


@dataclass
class StateGraphResult:
    generated_at: float
    account_mode: str
    request_count: int
    states: list[StateNode]
    transitions: list[StateTransition]
    boundary_opportunities: list[dict[str, Any]]
    next_best_actions: list[str]


def run_state_graph_engine(input_dir: str | Path = "data/input", reports_dir: str | Path = "data/reports", top: int = 80) -> StateGraphResult:
    input_dir = Path(input_dir); reports_dir = Path(reports_dir)
    reports_dir.mkdir(parents=True, exist_ok=True)
    envs = load_dir(input_dir) if input_dir.exists() else []
    by_state: dict[str, dict[str, Any]] = {}
    endpoint_states: dict[str, set[str]] = {}
    role_state_seen: dict[str, set[str]] = {}

    for env in envs:
        text = _blob(env)
        states = _states_for(text)
        if not states:
            continue
        endpoint = f"{str(getattr(env, 'method', 'GET')).upper()} {normalize_endpoint(str(getattr(env, 'url', '') or ''))}"
        role = _role(env)
        endpoint_states.setdefault(endpoint, set()).update(states)
        role_state_seen.setdefault(role, set()).update(states)
        for state in states:
            row = by_state.setdefault(state, {"roles": set(), "endpoints": set(), "markers": set(), "owner_marker_count": 0, "uuid_count": 0})
            row["roles"].add(role)
            row["endpoints"].add(endpoint)
            if any(m in text.lower() for m in GATE_MARKERS):
                row["markers"].add("gate_or_precondition_marker")
            if "graphql" in text.lower():
                row["markers"].add("graphql_state_surface")
            owner_hits = OWNER_RE.findall(text)
            uuid_hits = UUID_RE.findall(text)
            row["owner_marker_count"] += len(owner_hits)
            row["uuid_count"] += min(len(uuid_hits), 20)
            if owner_hits:
                row["markers"].add("owner_or_identity_marker")
            if uuid_hits:
                row["markers"].add("uuid_entity_marker")

    nodes: list[StateNode] = []
    for state, row in by_state.items():
        nodes.append(StateNode(
            state_id=state,
            roles=sorted(x for x in row["roles"] if x),
            endpoints=sorted(row["endpoints"], key=len)[:top],
            markers=sorted(row["markers"]),
            owner_marker_count=int(row["owner_marker_count"]),
            uuid_count=int(row["uuid_count"]),
            criticality=_criticality(state),
        ))
    nodes.sort(key=lambda n: (n.criticality, len(n.roles), n.owner_marker_count), reverse=True)

    transitions: list[StateTransition] = []
    present = {n.state_id for n in nodes}
    for i, src in enumerate(STATE_ORDER):
        if src not in present:
            continue
        for dst in STATE_ORDER[i+1:]:
            if dst not in present:
                continue
            src_node = next(n for n in nodes if n.state_id == src)
            dst_node = next(n for n in nodes if n.state_id == dst)
            roles = sorted(set(src_node.roles) & set(dst_node.roles) or set(src_node.roles) | set(dst_node.roles))
            ev = list(dict.fromkeys((src_node.endpoints[:4] + dst_node.endpoints[:4])))[:8]
            risk = _transition_risk(src, dst)
            priority = _criticality(dst) + (40 if len(roles) >= 2 else 0) + (30 if risk == "high" else 10 if risk == "medium" else 0)
            transitions.append(StateTransition(
                transition_id=f"state_transition_{len(transitions)+1:03d}",
                source=src,
                target=dst,
                roles=roles,
                evidence_endpoints=ev,
                risk=risk,
                hypothesis=_transition_hypothesis(src, dst),
                priority=priority,
            ))
            break
    transitions.sort(key=lambda t: t.priority, reverse=True)

    account_mode = _account_mode(present, role_state_seen)
    boundary_ops = _boundary_ops(nodes, transitions)[:top]
    result = StateGraphResult(
        generated_at=time.time(),
        account_mode=account_mode,
        request_count=len(envs),
        states=nodes[:top],
        transitions=transitions[:top],
        boundary_opportunities=boundary_ops,
        next_best_actions=_next_actions(account_mode, nodes, transitions),
    )
    _write(result, reports_dir)
    return result


def _transition_risk(src: str, dst: str) -> str:
    if dst in {"withdraw_visible", "wallet_visible", "kyc_verified_or_unknown", "deposit_visible", "invoice_paid", "invoice_refund", "invoice_reopen"}:
        return "high"
    if dst in {"session_bootstrapped", "security_controls_visible", "transaction_history_visible", "kyc_pending", "invoice_draft", "invoice_review", "invoice_canceled"}:
        return "medium"
    return "low"


def _transition_hypothesis(src: str, dst: str) -> str:
    return f"Check whether {src} can incorrectly unlock, preview, or bind ownership for {dst} before the legitimate gate is satisfied."


def _account_mode(present: set[str], role_state_seen: dict[str, set[str]]) -> str:
    if "pre_kyc" in present and {"oauth_started", "authenticated", "session_bootstrapped", "wallet_visible", "kyc_pending"} & present:
        return "EMPTY_OR_PRE_KYC_ATTACK_SURFACE"
    if {"wallet_visible", "withdraw_visible", "transaction_history_visible"} & present and {"kyc_verified_or_unknown", "kyc_pending"} & present:
        return "FULL_OR_RICH_ACCOUNT_SURFACE"
    if {"oauth_started", "authenticated"} & present:
        return "SPARSE_AUTHENTICATED_ATTACK_SURFACE"
    return "NEEDS_BETTER_STATE_CAPTURE"


def _boundary_ops(nodes: list[StateNode], transitions: list[StateTransition]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    node_by = {n.state_id: n for n in nodes}
    for tr in transitions:
        dst = node_by.get(tr.target)
        if not dst:
            continue
        if tr.risk in {"high", "medium"}:
            out.append({
                "opportunity_id": f"state_boundary_{len(out)+1:03d}",
                "source_state": tr.source,
                "target_state": tr.target,
                "priority": tr.priority,
                "risk": tr.risk,
                "roles": tr.roles,
                "endpoint": tr.evidence_endpoints[0] if tr.evidence_endpoints else "unknown",
                "evidence_endpoints": tr.evidence_endpoints,
                "owner_marker_count": dst.owner_marker_count,
                "uuid_count": dst.uuid_count,
                "safe_stop": ("MAX_POWER: execute invoice/state transition to impact and verify readback" if lab_max_power_enabled() else "Stop before foreign/private data exposure, money movement, KYC/account mutation, or destructive state change."),
                "proof_goal": ("execute and prove the transition/gate impact with paired role evidence" if lab_max_power_enabled() else "prove the transition/gate boundary with paired role evidence and no violation"),
                "max_power_execute_to_impact": bool(lab_max_power_enabled()),
            })
    return out


def _next_actions(mode: str, nodes: list[StateNode], transitions: list[StateTransition]) -> list[str]:
    actions = [
        "Hunt state transitions, not isolated endpoints.",
        "For each signal, ask: what capability/state could this unlock next, and where is the safe boundary?",
    ]
    if "EMPTY" in mode or "SPARSE" in mode:
        actions.append("Prioritize OAuth/session/bootstrap/pre-KYC/wallet-preview transitions; empty accounts are a primary surface.")
    if "FULL" in mode:
        actions.append("Prioritize KYC/wallet/withdraw/transaction/accounting transitions and ownership coupling.")
    if not transitions:
        actions.append("Capture at least one route in auth/session/account/wallet or KYC flow for both roles.")
    return actions


def _write(result: StateGraphResult, reports_dir: Path) -> None:
    data = asdict(result)
    (reports_dir / "STATE_GRAPH_ENGINE.json").write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    lines = [
        "# ALIS X — State Graph Engine",
        "",
        "State-transition model for empty and full account surfaces.",
        "",
        f"- mode: **{result.account_mode}**",
        f"- requests: **{result.request_count}**",
        f"- states: **{len(result.states)}**",
        f"- transitions: **{len(result.transitions)}**",
        f"- boundary opportunities: **{len(result.boundary_opportunities)}**",
        "",
        "## Top states",
    ]
    for n in result.states[:20]:
        lines.append(f"- `{n.state_id}` criticality={n.criticality} roles={','.join(n.roles) or '-'} endpoints={len(n.endpoints)} markers={','.join(n.markers) or '-'}")
    lines += ["", "## Top transitions"]
    for t in result.transitions[:30]:
        lines.append(f"- `{t.source}` → `{t.target}` risk={t.risk} priority={t.priority} roles={','.join(t.roles) or '-'}")
        lines.append(f"  - {t.hypothesis}")
    lines += ["", "## Next best actions"] + [f"- {a}" for a in result.next_best_actions]
    (reports_dir / "STATE_GRAPH_ENGINE.md").write_text("\n".join(lines), encoding="utf-8")
