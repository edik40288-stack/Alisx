
from __future__ import annotations

"""Micro Signal Hunter.

Collects tiny but meaningful inconsistencies from capture and existing reports,
then converts them into safe escalation crumbs. This is not a duplicate hunter
or executor. It is a signal substrate for the semantic cortex, top-3 direction
selection, boundary ladder and control brain.

Read-only: no request is sent, no state is mutated, no boundary is crossed.
"""

import json
import re
import time
from collections import defaultdict
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from alisx.analyzers.capabilities import normalize_endpoint
from alisx.core.loader import load_dir

HIGH_VALUE = {
    "wallet": ("wallet", "balance", "asset", "whitelist", "white-list"),
    "withdraw": ("withdraw", "beneficiary", "payout", "withdrawal"),
    "deposit": ("deposit", "address", "network"),
    "kyc": ("kyc", "identity", "verification", "verify", "document", "selfie", "applicant"),
    "session": ("session", "validate", "device", "oauth", "token", "refresh"),
    "account": ("account", "profile", "settings", "activity", "userinfo"),
    "transaction": ("transaction", "history", "orders", "ledger"),
    "affiliate": ("affiliate", "referral", "commission", "stats"),
    "security": ("password", "2fa", "mfa", "api key", "apikey", "security", "scope"),
    "graphql": ("graphql", "operationname", "mutation", "query"),
}
FAMILY_WEIGHT = {
    "withdraw": 115, "wallet": 110, "kyc": 105, "security": 98, "session": 92,
    "transaction": 88, "deposit": 86, "account": 82, "graphql": 80, "affiliate": 72,
}
OWNER_RE = re.compile(r"\b(userId|user_id|accountId|account_id|ownerId|owner_id|customerId|customer_id|profileId|clientId|sub|email|phone)\b", re.I)
UUID_RE = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.I)
GATE_RE = re.compile(r"(403|401|forbidden|unauthorized|not verified|unverified|restricted|disabled|pending|requires|not allowed|limit)", re.I)
NOISE_RE = re.compile(r"(_next/static|/static/|\.js($|\?)|\.css($|\?)|\.png|\.jpg|\.svg|\.ico|analytics|telemetry|sentry|rum|charting_library)", re.I)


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
    for v in (getattr(env, "body", None), getattr(env, "response_body", None), getattr(env, "headers", None)):
        try:
            parts.append(json.dumps(v, ensure_ascii=False, default=str))
        except Exception:
            parts.append(str(v))
    return " ".join(parts)[:30000]


def _family(text: str) -> str:
    low = text.lower()
    best = "business_logic"; best_hits = 0
    for fam, words in HIGH_VALUE.items():
        hits = sum(1 for w in words if w in low)
        if hits > best_hits:
            best, best_hits = fam, hits
    return best


def _endpoint(env: Any) -> str:
    method = str(getattr(env, "method", "GET") or "GET").upper()
    return f"{method} {normalize_endpoint(str(getattr(env, 'url', '') or ''))}"


def _status(env: Any) -> int:
    try:
        return int(getattr(env, "status", 0) or 0)
    except Exception:
        return 0


def _rows(data: Any) -> list[dict[str, Any]]:
    if isinstance(data, list):
        return [x for x in data if isinstance(x, dict)]
    if isinstance(data, dict):
        for key in ("results", "findings", "items", "threads", "directives", "coverage", "transitions", "boundary_opportunities", "capabilities", "edges", "tasks", "surfaces", "ladders"):
            if isinstance(data.get(key), list):
                return [x for x in data[key] if isinstance(x, dict)]
    return []


@dataclass
class MicroSignal:
    signal_id: str
    family: str
    endpoint: str
    roles: list[str]
    signal_type: str
    strength: int
    confidence: str
    reason: str
    state_hint: str | None = None
    capability_hint: str | None = None
    evidence: dict[str, Any] = field(default_factory=dict)
    next_safe_step: str = "Pair evidence and promote into boundary ladder without mutating state."


@dataclass
class MicroSignalResult:
    generated_at: float
    request_count: int
    total_signals: int
    families: dict[str, int]
    top_signals: list[MicroSignal]
    direction_seed_count: int
    next_best_actions: list[str]


def run_micro_signal_hunter(input_dir: str | Path = "data/input", reports_dir: str | Path = "data/reports", top: int = 180) -> MicroSignalResult:
    input_dir = Path(input_dir); reports_dir = Path(reports_dir)
    reports_dir.mkdir(parents=True, exist_ok=True)
    envs = load_dir(input_dir) if input_dir.exists() else []
    signals: list[MicroSignal] = []
    by_endpoint: dict[str, list[Any]] = defaultdict(list)
    for env in envs:
        if NOISE_RE.search(str(getattr(env, "url", "") or "")):
            continue
        by_endpoint[_endpoint(env)].append(env)

    for endpoint, rows in by_endpoint.items():
        roles = sorted({_role(r) for r in rows})
        statuses = sorted({_status(r) for r in rows if _status(r)})
        blobs = [_blob(r) for r in rows]
        text = " ".join(blobs)
        fam = _family(endpoint + " " + text)
        base = FAMILY_WEIGHT.get(fam, 50)
        owner_hits = len(OWNER_RE.findall(text))
        uuid_hits = len(UUID_RE.findall(text))
        gate_hits = len(GATE_RE.findall(text))
        has_pair = {"attacker", "victim"}.issubset(set(roles))
        if has_pair:
            signals.append(MicroSignal(
                signal_id=f"micro_{len(signals)+1:04d}", family=fam, endpoint=endpoint, roles=roles,
                signal_type="paired_route_observed", strength=base + 35,
                confidence="medium" if base < 90 else "high",
                reason="Same normalized route observed in attacker and victim sessions; usable for cross-role boundary reasoning.",
                evidence={"statuses": statuses, "request_count": len(rows)},
            ))
        if len(statuses) > 1:
            signals.append(MicroSignal(
                signal_id=f"micro_{len(signals)+1:04d}", family=fam, endpoint=endpoint, roles=roles,
                signal_type="status_divergence", strength=base + 42,
                confidence="medium", reason=f"Different statuses on same route: {statuses}; may indicate gate, role, or state boundary.",
                evidence={"statuses": statuses},
            ))
        if owner_hits or uuid_hits:
            signals.append(MicroSignal(
                signal_id=f"micro_{len(signals)+1:04d}", family=fam, endpoint=endpoint, roles=roles,
                signal_type="ownership_or_entity_marker", strength=base + min(55, owner_hits * 5 + uuid_hits * 2),
                confidence="medium" if owner_hits < 2 else "high",
                reason="Owner/entity markers exist in captured request or response; can be linked to ownership proof path.",
                evidence={"owner_marker_hits": owner_hits, "uuid_hits": uuid_hits},
            ))
        if gate_hits:
            signals.append(MicroSignal(
                signal_id=f"micro_{len(signals)+1:04d}", family=fam, endpoint=endpoint, roles=roles,
                signal_type="gate_or_precondition_marker", strength=base + min(50, gate_hits * 6),
                confidence="medium", reason="Captured gate/precondition markers; useful for empty-account and state-transition hunt.",
                evidence={"gate_hits": gate_hits},
            ))
        if "graphql" in endpoint.lower() or "operationname" in text.lower():
            signals.append(MicroSignal(
                signal_id=f"micro_{len(signals)+1:04d}", family="graphql", endpoint=endpoint, roles=roles,
                signal_type="graphql_surface", strength=max(base, 80) + 25,
                confidence="medium", reason="GraphQL route can hide capability and ownership boundaries behind operations.",
                capability_hint="graphql.operation", evidence={"request_count": len(rows)},
            ))

    # Promote prior reports into micro-signals, but only as seeds; executor remains bounded elsewhere.
    for report in ["STATE_GRAPH_ENGINE.json", "CAPABILITY_GRAPH.json", "EMPTY_ACCOUNT_STRATEGY.json", "SEMANTIC_CORTEX_DIRECTIVES.json", "BOUNDARY_LADDER.json", "OWNERSHIP_PROOF_ENGINE.json", "PRECISION_HUNTER.json", "WIDE_HUNTER_MATRIX.json"]:
        for item in _rows(_read(reports_dir / report, []))[:500]:
            blob = json.dumps(item, default=str, ensure_ascii=False)
            fam = _family(blob)
            endpoint = str(item.get("endpoint") or item.get("target") or item.get("root_surface") or item.get("capability_id") or item.get("transition_id") or "report://" + report)
            stype = "report_seed"
            if "boundary" in blob.lower(): stype = "boundary_seed"
            elif "transition" in blob.lower(): stype = "state_transition_seed"
            elif "capability" in blob.lower(): stype = "capability_seed"
            strength = FAMILY_WEIGHT.get(fam, 55) + (60 if stype == "boundary_seed" else 40 if stype in {"state_transition_seed", "capability_seed"} else 20)
            signals.append(MicroSignal(
                signal_id=f"micro_{len(signals)+1:04d}", family=fam, endpoint=endpoint, roles=list(item.get("roles") or []),
                signal_type=stype, strength=strength, confidence=str(item.get("confidence") or "medium"),
                reason=f"Promoted weak/small signal from {report} into universal hunt substrate.",
                state_hint=str(item.get("target") or item.get("state") or "") or None,
                capability_hint=str(item.get("capability_id") or item.get("target_capability") or "") or None,
                evidence={"source_report": report},
            ))

    # Dedupe by semantic fingerprint; keep strongest.
    best: dict[tuple[str, str, str], MicroSignal] = {}
    for s in signals:
        key = (s.family, s.endpoint, s.signal_type)
        if key not in best or s.strength > best[key].strength:
            best[key] = s
    top_signals = sorted(best.values(), key=lambda s: (s.strength, len(s.roles)), reverse=True)[:top]
    for i, s in enumerate(top_signals, 1):
        s.signal_id = f"micro_{i:04d}"
    fams: dict[str, int] = defaultdict(int)
    for s in top_signals:
        fams[s.family] += 1
    actions = [
        "Select top 3 directions from strongest paired/state/capability micro-signals.",
        "If no direct bug appears, escalate tiny signals through state → capability → safe boundary ladder.",
        "Do not discard empty-account signals; onboarding, OAuth, session and pre-KYC gates are primary surfaces.",
    ]
    result = MicroSignalResult(time.time(), len(envs), len(top_signals), dict(sorted(fams.items())), top_signals, len(top_signals), actions)
    _write(result, reports_dir)
    return result


def _write(result: MicroSignalResult, reports_dir: Path) -> None:
    data = asdict(result)
    (reports_dir / "MICRO_SIGNAL_HUNTER.json").write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    lines = ["# ALIS X — Micro Signal Hunter", "", "Universal tiny-signal substrate for state/capability escalation.", "", f"- requests: **{result.request_count}**", f"- signals: **{result.total_signals}**", "", "## Families"]
    lines += [f"- `{k}`: **{v}**" for k, v in result.families.items()] or ["- none"]
    lines += ["", "## Top signals"]
    for s in result.top_signals[:60]:
        lines += [f"### {s.signal_id} — `{s.family}` / `{s.signal_type}`", f"- endpoint: `{s.endpoint}`", f"- strength: **{s.strength}**", f"- confidence: `{s.confidence}`", f"- roles: `{', '.join(s.roles) or 'unknown'}`", f"- reason: {s.reason}", f"- next safe step: {s.next_safe_step}", ""]
    lines += ["## Next actions"] + [f"- {x}" for x in result.next_best_actions]
    (reports_dir / "MICRO_SIGNAL_HUNTER.md").write_text("\n".join(lines), encoding="utf-8")
