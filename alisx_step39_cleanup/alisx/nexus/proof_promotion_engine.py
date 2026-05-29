from __future__ import annotations

"""Proof Promotion Engine.

This is the hands layer between reasoning and execution. It consumes semantic
cortex, micro signals, top-3 directions, state/capability graphs, GraphQL
inventory and ownership candidates, then emits a small set of deterministic,
bounded proof threads. In normal mode it stays bounded. In ALISX_LAB_MAX_POWER it promotes threads as execute-to-impact tasks for the authorized lab target.
"""

import json
import re
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from alisx.core.env_policy import lab_max_power_enabled

HIGH_IMPACT = {
    "withdraw": 160, "wallet": 150, "kyc": 145, "session": 135,
    "graphql": 130, "account": 120, "transaction": 118, "deposit": 112,
    "security": 110, "affiliate": 90, "business_logic": 80,
}
OWNER_RE = re.compile(r"(owner|user[_-]?id|account[_-]?id|customer|victim|attacker|email|phone|wallet[_-]?id|session)", re.I)
STATE_RE = re.compile(r"(state|transition|pre[_-]?kyc|unverified|verified|enabled|disabled|locked|visible|gate|capability)", re.I)
NOISE_RE = re.compile(r"(_next/static|/static/|\.js($|\?)|\.css($|\?)|\.png|\.jpg|\.svg|telemetry|analytics|sentry|rum)", re.I)


def _read(path: Path, default: Any) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return default


def _rows(data: Any) -> list[dict[str, Any]]:
    if isinstance(data, list):
        return [x for x in data if isinstance(x, dict)]
    if isinstance(data, dict):
        for key in ("promoted_threads", "threads", "directions", "top_signals", "ladders", "boundary_opportunities", "capabilities", "edges", "results", "findings", "directives", "chains", "tasks"):
            if isinstance(data.get(key), list):
                return [x for x in data[key] if isinstance(x, dict)]
    return []


def _endpoint(item: dict[str, Any]) -> str:
    for k in ("endpoint", "target", "target_endpoint", "url", "root_surface"):
        v = item.get(k)
        if isinstance(v, str) and v:
            if v.startswith(("GET ", "POST ", "PUT ", "PATCH ", "DELETE ")):
                return v.split(" ", 1)[1]
            return v
    cap = item.get("capability_id") or item.get("direction_id") or item.get("opportunity_id")
    return f"report://{cap or 'unknown'}"


def _method(item: dict[str, Any]) -> str:
    raw = str(item.get("method") or item.get("http_method") or "GET").upper()
    ep = str(item.get("endpoint") or item.get("target") or "")
    if ep.startswith(("GET ", "POST ", "PUT ", "PATCH ", "DELETE ")):
        return ep.split(" ", 1)[0].upper()
    return raw if raw in {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"} else "GET"


def _family(item: dict[str, Any]) -> str:
    blob = json.dumps(item, ensure_ascii=False, default=str).lower()
    for fam in ("withdraw", "wallet", "kyc", "session", "graphql", "account", "transaction", "deposit", "security", "affiliate"):
        if fam in blob:
            return fam
    return str(item.get("family") or item.get("domain") or "business_logic")


def _fingerprint(method: str, endpoint: str, family: str, state_path: str) -> str:
    base = re.sub(r"[?&](state|code|token|authuser|prompt|scope|iss)=[^&]+", "", endpoint)
    base = re.sub(r"[0-9a-f]{8}-[0-9a-f-]{27,}", "{uuid}", base, flags=re.I)
    return f"{method}:{family}:{base}:{state_path}"[:260]


@dataclass
class ProofThread:
    thread_id: str
    family: str
    method: str
    endpoint: str
    score: int
    confidence: str
    source_reports: list[str]
    state_path: list[str] = field(default_factory=list)
    capability_path: list[str] = field(default_factory=list)
    evidence_requirements: list[str] = field(default_factory=list)
    safe_actions: list[str] = field(default_factory=list)
    stop_condition: str = "Stop before private/foreign data exposure, money movement, KYC/account mutation, or destructive state change."
    promotion_reason: str = ""
    execution_mode: str = "bounded_read_safe"


@dataclass
class ProofPromotionResult:
    generated_at: float
    input_rows: int
    promoted_count: int
    deterministic_count: int
    families: dict[str, int]
    promoted_threads: list[ProofThread]
    next_best_actions: list[str]


def _score_item(item: dict[str, Any], source: str) -> tuple[int, list[str], list[str], str]:
    blob = json.dumps(item, default=str, ensure_ascii=False).lower()[:24000]
    fam = _family(item)
    score = HIGH_IMPACT.get(fam, 70)
    state_path: list[str] = []
    capability_path: list[str] = []
    if OWNER_RE.search(blob): score += 55
    if STATE_RE.search(blob): score += 45
    if "boundary" in blob: score += 50
    if "protected" in blob: score += 18
    if "confirmed" in blob: score += 70
    if "replay_failed" in blob or "noise" in blob: score -= 35
    if "graphql" in blob: score += 28
    if "sensitive" in blob or "critical_guarded" in blob: score += 44
    if "top3" in source.lower() or "direction" in blob: score += 35
    if "micro" in source.lower(): score += 20
    for key in ("state_path", "states", "transition", "source_state", "target_state"):
        v = item.get(key)
        if isinstance(v, list): state_path += [str(x) for x in v[:6]]
        elif isinstance(v, str) and v: state_path.append(v)
    for key in ("capability_path", "capabilities", "capability_id", "capability", "target_capability"):
        v = item.get(key)
        if isinstance(v, list): capability_path += [str(x) for x in v[:6]]
        elif isinstance(v, str) and v: capability_path.append(v)
    if not state_path:
        if fam == "session": state_path = ["oauth_or_login", "session_active", "account_context"]
        elif fam == "wallet": state_path = ["account_context", "wallet_visible", "wallet_boundary"]
        elif fam == "withdraw": state_path = ["wallet_visible", "withdraw_visible", "withdraw_gate"]
        elif fam == "kyc": state_path = ["pre_kyc", "kyc_started", "kyc_gate"]
        elif fam == "graphql": state_path = ["api_graphql_surface", "operation_context", "capability_gate"]
    if not capability_path:
        if fam in {"wallet", "withdraw", "deposit"}: capability_path = ["wallet.read", f"{fam}.guarded_boundary"]
        elif fam == "session": capability_path = ["session.validate", "account.bind"]
        elif fam == "kyc": capability_path = ["kyc.start", "identity.guard"]
        elif fam == "graphql": capability_path = ["graphql.read", "graphql.sensitive_operation"]
    confidence = "high" if score >= 210 else "medium" if score >= 150 else "low"
    return max(0, min(360, score)), state_path[:8], capability_path[:8], confidence


def run_proof_promotion_engine(reports_dir: str | Path = "data/reports", proofs_dir: str | Path = "data/proofs", top: int = 60) -> ProofPromotionResult:
    max_power = lab_max_power_enabled()
    reports_dir = Path(reports_dir); proofs_dir = Path(proofs_dir)
    reports_dir.mkdir(parents=True, exist_ok=True); proofs_dir.mkdir(parents=True, exist_ok=True)
    sources = [
        "TOP3_DIRECTION_ENGINE.json", "MICRO_SIGNAL_HUNTER.json", "STATE_GRAPH_ENGINE.json", "CAPABILITY_GRAPH.json",
        "SEMANTIC_CORTEX_DIRECTIVES.json", "BOUNDARY_LADDER.json", "GRAPHQL_OPERATION_INVENTORY.json",
        "OWNERSHIP_PROOF_ENGINE.json", "PRECISION_HUNTER.json", "WIDE_HUNTER_MATRIX.json", "IMPACT_CHAINS.json",
        "FINAL_CHAIN_SYNTHESIS.json", "ROOT_CAUSE_ENGINE.json",
    ]
    ranked: list[tuple[int, str, dict[str, Any], list[str], list[str], str]] = []
    for source in sources:
        for row in _rows(_read(reports_dir / source, []))[:900]:
            ep = _endpoint(row)
            if not ep or NOISE_RE.search(ep):
                continue
            score, states, caps, conf = _score_item(row, source)
            if score < 95:
                continue
            ranked.append((score, source, row, states, caps, conf))
    ranked.sort(key=lambda x: x[0], reverse=True)
    seen: set[str] = set()
    threads: list[ProofThread] = []
    families: dict[str, int] = {}
    for score, source, row, states, caps, conf in ranked:
        method = _method(row); endpoint = _endpoint(row); fam = _family(row)
        fp = _fingerprint(method, endpoint, fam, " > ".join(states + caps))
        if fp in seen:
            continue
        seen.add(fp)
        families[fam] = families.get(fam, 0) + 1
        thread = ProofThread(
            thread_id=f"proof_thread_{len(threads)+1:03d}", family=fam, method=method, endpoint=endpoint,
            score=score, confidence=conf, source_reports=[source], state_path=states, capability_path=caps,
            evidence_requirements=(
                [
                    "paired attacker/victim observation",
                    "role-isolated replay or captured comparison",
                    "owner/entity marker extraction",
                    "state/capability gate explanation",
                    "live mutation/readback impact evidence",
                ] if max_power else [
                    "paired attacker/victim observation",
                    "role-isolated replay or captured comparison",
                    "owner/entity marker extraction",
                    "state/capability gate explanation",
                    "sanitized/protected response OR boundary-ready stop reason",
                ]
            ),
            safe_actions=(
                [
                    "execute controlled lab mutation/replay through the boundary",
                    "collect baseline and paired role readback",
                    "collect post-mutation state/impact delta",
                    "send evidence to DecisionEngine for CONFIRMED/REFUTED",
                ] if max_power else [
                    "preserve captured evidence",
                    "compare paired roles without mutation",
                    "perform bounded read-safe check only if required",
                    "stop one step before private data/money/state mutation",
                    "write deterministic boundary proof thread",
                ]
            ),
            stop_condition=("MAX_POWER: no proof-promotion stop; execute to impact and verify readback." if max_power else "Stop before private/foreign data exposure, money movement, KYC/account mutation, or destructive state change."),
            promotion_reason=(f"{source} score={score}; MAX_POWER promotes this thread to execute-to-impact proof completion." if max_power else f"{source} score={score}; promoted because micro/state/capability/ownership evidence can form a bounded proof path."),
            execution_mode=("max_power_execute_to_impact" if max_power else ("guided_boundary" if method not in {"GET", "HEAD", "OPTIONS"} else "auto_safe_read")),
        )
        threads.append(thread)
        if len(threads) >= top:
            break
    deterministic = [t for t in threads if t.confidence in {"high", "medium"} and len(t.state_path) + len(t.capability_path) >= 2]
    result = ProofPromotionResult(
        generated_at=time.time(), input_rows=len(ranked), promoted_count=len(threads), deterministic_count=len(deterministic),
        families=families, promoted_threads=threads,
        next_best_actions=[
            "MAX_POWER: execute promoted proof threads to impact before broad hunter expansion." if lab_max_power_enabled() else "Execute top promoted proof threads before broad hunter expansion.",
            "Prefer deterministic state/capability boundary chains over more suspect volume.",
            "If no confirmed bug emerges, continue micro-signal escalation within the top-3 directions.",
        ],
    )
    payload = asdict(result)
    (reports_dir / "PROOF_PROMOTION_ENGINE.json").write_text(json.dumps(payload, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    (reports_dir / "DETERMINISTIC_PROOF_THREADS.json").write_text(json.dumps([asdict(t) for t in deterministic[:top]], indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    (proofs_dir / "DETERMINISTIC_PROOF_THREADS.json").write_text(json.dumps([asdict(t) for t in deterministic[:top]], indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    lines = ["# ALIS X — Proof Promotion Engine", "", "Turns reasoning into deterministic bounded proof threads.", "", f"- input_rows: **{len(ranked)}**", f"- promoted_count: **{len(threads)}**", f"- deterministic_count: **{len(deterministic)}**", "", "## Families"]
    lines += [f"- {k}: {v}" for k, v in sorted(families.items(), key=lambda x: (-x[1], x[0]))]
    lines += ["", "## Top promoted proof threads"]
    for t in threads[:30]:
        lines += [f"### {t.thread_id} — {t.family}", f"- score: **{t.score}** confidence: `{t.confidence}` mode: `{t.execution_mode}`", f"- target: `{t.method} {t.endpoint}`", f"- state_path: `{' -> '.join(t.state_path)}`", f"- capability_path: `{' -> '.join(t.capability_path)}`", f"- reason: {t.promotion_reason}", f"- stop: {t.stop_condition}", ""]
    text = "\n".join(lines)
    (reports_dir / "PROOF_PROMOTION_ENGINE.md").write_text(text, encoding="utf-8")
    (proofs_dir / "PROOF_PROMOTION_ENGINE.md").write_text(text, encoding="utf-8")
    return result
