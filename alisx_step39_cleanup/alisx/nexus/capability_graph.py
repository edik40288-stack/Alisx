from __future__ import annotations

"""Capability Graph.

Maps what each account appears allowed to see/do now and which guarded
capabilities are near the next safe boundary. Works for empty, sparse and full
accounts. Read-only: it consumes captured requests and reports.
"""

import json
import re
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from alisx.analyzers.capabilities import normalize_endpoint
from alisx.core.loader import load_dir

CAPABILITY_KEYWORDS: tuple[tuple[str, tuple[str, ...], int], ...] = (
    ("auth.oauth", ("oauth", "idpresponse", "token", "login", "signup"), 55),
    ("session.manage", ("session", "validate", "device", "logout", "refresh"), 72),
    ("account.profile", ("profile", "settings", "account", "userinfo", "activity"), 68),
    ("kyc.identity", ("kyc", "identity", "verification", "verify", "document", "selfie"), 92),
    ("wallet.view", ("wallet", "balance", "asset", "white-list", "whitelist"), 98),
    ("wallet.deposit", ("deposit", "address", "network"), 88),
    ("wallet.withdraw", ("withdraw", "beneficiary", "payout", "withdrawal"), 100),
    ("transaction.history", ("transaction", "history", "orders", "ledger"), 86),
    ("affiliate.rewards", ("affiliate", "referral", "commission", "stats"), 74),
    ("security.controls", ("password", "2fa", "mfa", "security", "api key", "apikey", "scope"), 84),
    ("graphql.operation", ("graphql", "operationname", "mutation", "query"), 82),
)
GUARD_WORDS = ("403", "401", "forbidden", "unauthorized", "not verified", "kyc", "restricted", "disabled", "not allowed", "pending", "limit", "requires")
SENSITIVE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
OP_RE = re.compile(r'"operationName"\s*:\s*"([^"]+)"|\b(mutation|query)\s+([A-Za-z0-9_]+)', re.I)


def _read(path: Path, default: Any) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return default


def _role(env: Any) -> str:
    r = getattr(env, "role", "unknown")
    return getattr(r, "value", str(r)) or "unknown"


def _blob(env: Any) -> str:
    parts = [str(getattr(env, "url", "") or ""), str(getattr(env, "method", "") or ""), str(getattr(env, "status", "") or "")]
    for v in (getattr(env, "body", None), getattr(env, "response_body", None)):
        try: parts.append(json.dumps(v, ensure_ascii=False, default=str))
        except Exception: parts.append(str(v))
    return " ".join(parts)[:16000]


@dataclass
class CapabilityNode:
    capability_id: str
    roles: list[str] = field(default_factory=list)
    endpoints: list[str] = field(default_factory=list)
    observed_methods: list[str] = field(default_factory=list)
    guarded: bool = False
    sensitive: bool = False
    criticality: int = 0
    state_dependency: str = ""


@dataclass
class CapabilityEdge:
    edge_id: str
    source: str
    target: str
    relation: str
    priority: int
    proof_question: str


@dataclass
class CapabilityGraphResult:
    generated_at: float
    request_count: int
    account_surface: str
    capabilities: list[CapabilityNode]
    edges: list[CapabilityEdge]
    gaps: list[str]
    next_best_actions: list[str]


def run_capability_graph(input_dir: str | Path = "data/input", reports_dir: str | Path = "data/reports", top: int = 80) -> CapabilityGraphResult:
    input_dir = Path(input_dir); reports_dir = Path(reports_dir); reports_dir.mkdir(parents=True, exist_ok=True)
    envs = load_dir(input_dir) if input_dir.exists() else []
    by_cap: dict[str, dict[str, Any]] = {}
    for env in envs:
        text = _blob(env); low = text.lower()
        endpoint = f"{str(getattr(env, 'method', 'GET')).upper()} {normalize_endpoint(str(getattr(env, 'url', '') or ''))}"
        method = str(getattr(env, "method", "GET") or "GET").upper()
        role = _role(env)
        caps = [cap for cap, words, _ in CAPABILITY_KEYWORDS if any(w in low for w in words)]
        if "graphql" in low:
            for m in OP_RE.finditer(text):
                op = m.group(1) or m.group(3)
                if op:
                    caps.append("graphql.operation:" + op[:80])
        for cap in sorted(set(caps)):
            base_id = cap.split(":", 1)[0]
            row = by_cap.setdefault(cap, {"roles": set(), "endpoints": set(), "methods": set(), "guarded": False, "sensitive": False, "criticality": _cap_weight(base_id), "state_dependency": _state_dep(base_id)})
            row["roles"].add(role); row["endpoints"].add(endpoint); row["methods"].add(method)
            if any(w in low for w in GUARD_WORDS): row["guarded"] = True
            if method in SENSITIVE_METHODS or "mutation" in low or base_id in {"wallet.withdraw", "kyc.identity", "security.controls"}: row["sensitive"] = True
    nodes = [CapabilityNode(
        capability_id=cap,
        roles=sorted(x for x in row["roles"] if x),
        endpoints=sorted(row["endpoints"], key=len)[:top],
        observed_methods=sorted(row["methods"]),
        guarded=bool(row["guarded"]),
        sensitive=bool(row["sensitive"]),
        criticality=int(row["criticality"]),
        state_dependency=str(row["state_dependency"]),
    ) for cap, row in by_cap.items()]
    nodes.sort(key=lambda n: (n.criticality, n.sensitive, n.guarded, len(n.roles)), reverse=True)
    edges = _edges(nodes)[:top]
    gaps = _gaps(nodes)
    surface = _surface(nodes)
    result = CapabilityGraphResult(time.time(), len(envs), surface, nodes[:top], edges, gaps, _actions(surface, nodes, gaps))
    _write(result, reports_dir)
    return result


def _cap_weight(cap: str) -> int:
    for c, _, w in CAPABILITY_KEYWORDS:
        if c == cap:
            return w
    if cap.startswith("graphql.operation"):
        return 82
    return 50


def _state_dep(cap: str) -> str:
    return {
        "auth.oauth": "anonymous_or_logged_out",
        "session.manage": "authenticated_session",
        "account.profile": "authenticated_account",
        "kyc.identity": "pre_kyc_or_kyc_pending",
        "wallet.view": "authenticated_or_wallet_enabled",
        "wallet.deposit": "wallet_enabled_or_deposit_allowed",
        "wallet.withdraw": "kyc_verified_and_withdraw_enabled",
        "transaction.history": "account_or_wallet_history",
        "affiliate.rewards": "account_initialized_or_referral_enabled",
        "security.controls": "authenticated_security_context",
        "graphql.operation": "operation_specific",
    }.get(cap, "unknown")


def _edges(nodes: list[CapabilityNode]) -> list[CapabilityEdge]:
    ids = {n.capability_id.split(":", 1)[0] for n in nodes}
    desired = [
        ("auth.oauth", "session.manage", "auth_bootstraps_session"),
        ("session.manage", "account.profile", "session_binds_account"),
        ("account.profile", "kyc.identity", "account_enters_identity_gate"),
        ("kyc.identity", "wallet.view", "identity_gate_unlocks_wallet"),
        ("wallet.view", "wallet.deposit", "wallet_view_precedes_deposit"),
        ("wallet.view", "wallet.withdraw", "wallet_view_precedes_withdraw"),
        ("wallet.view", "transaction.history", "wallet_links_ledger"),
        ("account.profile", "affiliate.rewards", "account_links_rewards"),
        ("session.manage", "security.controls", "session_links_security"),
        ("graphql.operation", "wallet.view", "graphql_may_hide_wallet_capabilities"),
    ]
    out: list[CapabilityEdge] = []
    for src, dst, rel in desired:
        if src in ids and dst in ids:
            out.append(CapabilityEdge(f"cap_edge_{len(out)+1:03d}", src, dst, rel, _cap_weight(dst), f"Can {src} incorrectly expose or unlock {dst} before its expected state dependency?"))
    return sorted(out, key=lambda e: e.priority, reverse=True)


def _gaps(nodes: list[CapabilityNode]) -> list[str]:
    ids = {n.capability_id.split(":", 1)[0] for n in nodes}
    gaps = []
    for cap in ["session.manage", "kyc.identity", "wallet.view", "wallet.withdraw", "transaction.history", "security.controls"]:
        if cap not in ids:
            gaps.append(f"missing_or_unobserved:{cap}")
    if not any(len(n.roles) >= 2 for n in nodes):
        gaps.append("low_pairing:capabilities_not_seen_in_both_roles")
    return gaps


def _surface(nodes: list[CapabilityNode]) -> str:
    ids = {n.capability_id.split(":", 1)[0] for n in nodes}
    if {"wallet.view", "wallet.withdraw", "transaction.history"} & ids and "kyc.identity" in ids:
        return "FULL_ACCOUNT_CAPABILITY_SURFACE"
    if {"auth.oauth", "session.manage", "account.profile"} & ids and ({"kyc.identity", "wallet.view"} & ids):
        return "EMPTY_OR_PRE_KYC_CAPABILITY_SURFACE"
    if ids:
        return "SPARSE_AUTHENTICATED_CAPABILITY_SURFACE"
    return "NEEDS_CAPABILITY_CAPTURE"


def _actions(surface: str, nodes: list[CapabilityNode], gaps: list[str]) -> list[str]:
    actions = ["Use capability graph as the bridge from small signal to highest safe boundary."]
    if "EMPTY" in surface or "SPARSE" in surface:
        actions.append("For empty accounts, promote auth/session/account/profile crumbs into KYC/wallet capability boundary questions.")
    if "FULL" in surface:
        actions.append("For full accounts, prioritize wallet/withdraw/transaction/identity ownership coupling.")
    if gaps:
        actions.append("Next capture should cover: " + ", ".join(gaps[:5]))
    return actions


def _write(result: CapabilityGraphResult, reports_dir: Path) -> None:
    data = asdict(result)
    (reports_dir / "CAPABILITY_GRAPH.json").write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    lines = ["# ALIS X — Capability Graph", "", f"- surface: **{result.account_surface}**", f"- requests: **{result.request_count}**", f"- capabilities: **{len(result.capabilities)}**", f"- edges: **{len(result.edges)}**", "", "## Top capabilities"]
    for n in result.capabilities[:30]:
        lines.append(f"- `{n.capability_id}` criticality={n.criticality} roles={','.join(n.roles) or '-'} guarded={n.guarded} sensitive={n.sensitive} dependency=`{n.state_dependency}`")
    lines += ["", "## Capability edges"]
    for e in result.edges[:30]:
        lines.append(f"- `{e.source}` → `{e.target}` relation={e.relation} priority={e.priority}")
        lines.append(f"  - {e.proof_question}")
    lines += ["", "## Gaps"] + [f"- {g}" for g in result.gaps[:30]]
    lines += ["", "## Next best actions"] + [f"- {a}" for a in result.next_best_actions]
    (reports_dir / "CAPABILITY_GRAPH.md").write_text("\n".join(lines), encoding="utf-8")
