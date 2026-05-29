from __future__ import annotations

"""Data-grounded offensive intuition for ALIS X.

This is not a free-form AI imagination layer. It only creates hypotheses from
observed artifacts that already exist in the organism: micro-signals, state graph,
capability graph, GraphQL inventory, lineage, replay and previous convergence.
Every hypothesis must carry anchors, expected evidence, a safe check and a stop
condition. If there are not enough anchors, it is not emitted.
"""

import json
import re
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from alisx.core.env_policy import lab_max_power_enabled
from alisx.core.policy_authority import runtime_decision_authority, PolicyAction

HIGH_VALUE = {
    "withdraw": 120,
    "wallet": 116,
    "kyc": 112,
    "session": 106,
    "graphql": 104,
    "account": 96,
    "transaction": 92,
    "deposit": 88,
    "security": 84,
    "affiliate": 70,
    "capability": 98,
    "state": 98,
}

CROSS_SURFACE = {
    "wallet": ["graphql", "session", "account", "kyc", "withdraw", "deposit"],
    "withdraw": ["wallet", "kyc", "session", "account", "graphql"],
    "kyc": ["session", "account", "wallet", "graphql"],
    "session": ["oauth", "account", "graphql", "security", "wallet"],
    "graphql": ["wallet", "account", "kyc", "session", "withdraw"],
    "account": ["session", "graphql", "kyc", "wallet", "security"],
}


def _read(path: Path, default: Any) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return default


def _rows(data: Any, *keys: str) -> list[dict[str, Any]]:
    if isinstance(data, list):
        return [x for x in data if isinstance(x, dict)]
    if isinstance(data, dict):
        for key in keys:
            if isinstance(data.get(key), list):
                return [x for x in data[key] if isinstance(x, dict)]
        for key in (
            "top_signals", "signals", "directions", "transitions", "edges", "rows",
            "threads", "elite_proof_threads", "promoted_threads", "boundary_opportunities",
            "capabilities", "operations", "items", "results",
        ):
            if isinstance(data.get(key), list):
                return [x for x in data[key] if isinstance(x, dict)]
    return []


def _blob(x: Any) -> str:
    try:
        return json.dumps(x, ensure_ascii=False, default=str).lower()
    except Exception:
        return str(x).lower()


def _endpoint(x: dict[str, Any]) -> str:
    ep = str(x.get("endpoint") or x.get("url") or x.get("target") or x.get("root_surface") or "")
    if ep.startswith(("GET ", "POST ", "PUT ", "PATCH ", "DELETE ")):
        ep = ep.split(" ", 1)[1]
    return ep


def _method(x: dict[str, Any]) -> str:
    ep = str(x.get("endpoint") or "")
    if ep.startswith(("GET ", "POST ", "PUT ", "PATCH ", "DELETE ")):
        return ep.split(" ", 1)[0]
    return str(x.get("method") or "POST" if "graphql" in _endpoint(x).lower() else x.get("method") or "GET").upper()


def _family(x: dict[str, Any]) -> str:
    explicit = str(x.get("family") or x.get("domain") or "").lower()
    if explicit:
        for fam in HIGH_VALUE:
            if fam in explicit:
                return fam
    b = _blob(x)
    for fam in HIGH_VALUE:
        if fam in b:
            return fam
    return "business_logic"


def _norm(ep: str) -> str:
    ep = re.sub(r"[?&](state|code|token|authuser|prompt|scope|iss|_rsc)=[^&]+", "", ep)
    ep = re.sub(r"[0-9a-f]{8}-[0-9a-f-]{27,}", "{uuid}", ep, flags=re.I)
    ep = re.sub(r"iVBORw0KGgo[A-Za-z0-9_\-]+", "{blob}", ep)
    return ep[:240]


@dataclass
class IntuitionHypothesis:
    hypothesis_id: str
    family: str
    title: str
    endpoint: str
    method: str
    intuition_score: int
    novelty: str
    confidence: str
    root_assumption_to_challenge: str
    why_this_is_non_obvious: str
    data_anchors: list[dict[str, Any]] = field(default_factory=list)
    expected_evidence: list[str] = field(default_factory=list)
    safe_check_plan: list[dict[str, str]] = field(default_factory=list)
    adaptive_fallbacks: list[str] = field(default_factory=list)
    stop_condition: str = "policy_authority_runtime"
    claim_limit: str = "Hypothesis only. Upgrade only when paired role evidence + owner/lineage/replay proof converge."


@dataclass
class HypothesisIntuitionResult:
    generated_at: float
    source_anchor_count: int
    hypothesis_count: int
    top_hypotheses: list[IntuitionHypothesis]
    rejected_reason: str
    next_best_actions: list[str]


def _anchor(kind: str, row: dict[str, Any], weight: int) -> dict[str, Any]:
    return {
        "kind": kind,
        "weight": weight,
        "family": _family(row),
        "endpoint": _endpoint(row),
        "method": _method(row),
        "summary": str(row.get("title") or row.get("signal_type") or row.get("verdict") or row.get("status") or row.get("reason") or "observed")[:240],
    }


def _safe_steps(family: str, endpoint: str) -> list[dict[str, str]]:
    policy = runtime_decision_authority().decide_boundary_plan(family=family, source="hypothesis_intuition_engine")
    base = [
        {"step": "1", "objective": "Reconstruct exact observed role/state context", "allowed": "read reports/capture and executable envelope candidates", "stop": "missing attacker/victim role context"},
        {"step": "2", "objective": "Find the same capability through a different surface", "allowed": "semantic planning + existing captured evidence", "stop": "no cross-surface relation"},
        {"step": "3", "objective": "Upgrade owner/capability/replay evidence", "allowed": "status/body-shape comparison plus canonical policy decision", "stop": "owner marker absent after fallback path"},
    ]
    if policy.action == PolicyAction.EXECUTE_TO_IMPACT:
        return base + [
            {"step": "4", "objective": "Materialize executable request", "allowed": "method/url/session/body via RuntimeDecisionAuthority", "stop": "missing URL/body/session"},
            {"step": "5", "objective": "Execute to impact", "allowed": "MAX_POWER execute_to_impact inside authorized scope", "stop": "hard scope failure or missing executable request"},
            {"step": "6", "objective": "Verify readback and decide", "allowed": "before/after + attacker/victim readback", "stop": "readback unavailable -> INCONCLUSIVE"},
        ]
    return base + [
        {"step": "4", "objective": "Run bounded read-safe paired comparison", "allowed": "read-only replay / current-tab navigation only", "stop": "private data or mutation would be next"},
        {"step": "5", "objective": "Write boundary proof or declare inconclusive", "allowed": "report only", "stop": "always stop before violation"},
    ]


def run_hypothesis_intuition_engine(
    input_dir: str | Path = "data/input",
    reports_dir: str | Path = "data/reports",
    proofs_dir: str | Path = "data/proofs",
    top: int = 24,
) -> HypothesisIntuitionResult:
    reports_dir = Path(reports_dir); proofs_dir = Path(proofs_dir)
    reports_dir.mkdir(parents=True, exist_ok=True); proofs_dir.mkdir(parents=True, exist_ok=True)

    micro = _rows(_read(reports_dir / "MICRO_SIGNAL_HUNTER.json", {}))
    dirs = _rows(_read(reports_dir / "TOP3_DIRECTION_ENGINE.json", {}), "directions")
    state = _rows(_read(reports_dir / "STATE_GRAPH_ENGINE.json", {}), "transitions", "boundary_opportunities")
    cap = _rows(_read(reports_dir / "CAPABILITY_GRAPH.json", {}), "edges", "capabilities")
    gql = _rows(_read(reports_dir / "GRAPHQL_OPERATION_INVENTORY.json", {}), "operations", "rows")
    lineage = _rows(_read(reports_dir / "OWNERSHIP_LINEAGE_ENGINE.json", {}), "rows")
    replay = _rows(_read(reports_dir / "DETERMINISTIC_REPLAY_CORE.json", {}), "signals") + _rows(_read(reports_dir / "ADAPTIVE_REPLAY_RESCUE.json", {}), "signals")
    conv = _rows(_read(reports_dir / "CONVERGED_PROOF_THREADS.json", []))
    root = _rows(_read(reports_dir / "ROOT_CAUSE_ENGINE.json", {}), "threads")

    anchors_by_key: dict[str, list[dict[str, Any]]] = {}
    for kind, rows, weight in [
        ("micro", micro, 14), ("direction", dirs, 18), ("state", state, 22), ("capability", cap, 22),
        ("graphql", gql, 18), ("lineage", lineage, 24), ("replay", replay, 20), ("converged", conv, 26), ("root_cause", root, 24),
    ]:
        for row in rows:
            fam = _family(row)
            ep = _norm(_endpoint(row) or str(row.get("endpoint") or row.get("target") or row.get("source") or fam))
            if not ep and kind not in {"state", "capability"}:
                continue
            key = f"{fam}:{ep or kind}"
            anchors_by_key.setdefault(key, []).append(_anchor(kind, row, weight))
            # Cross-surface clustering for non-obvious hypotheses.
            for peer in CROSS_SURFACE.get(fam, [])[:3]:
                anchors_by_key.setdefault(f"{peer}:{ep or kind}", []).append(_anchor(kind + ":cross", row, max(6, weight - 8)))

    hyps: list[IntuitionHypothesis] = []
    for key, anchors in anchors_by_key.items():
        fam, ep = key.split(":", 1)
        unique_kinds = {a["kind"].split(":", 1)[0] for a in anchors}
        if len(unique_kinds) < 2:
            continue
        endpoint = next((a["endpoint"] for a in anchors if a.get("endpoint")), ep if ep.startswith("http") else "")
        method = next((a["method"] for a in anchors if a.get("method") and a.get("method") != "GET"), "GET")
        base = HIGH_VALUE.get(fam, 60)
        score = base + sum(int(a.get("weight") or 0) for a in anchors[:8])
        if "state" in unique_kinds and "capability" in unique_kinds:
            score += 22
        if "lineage" in unique_kinds:
            score += 18
        if "replay" in unique_kinds:
            score += 16
        if "converged" in unique_kinds:
            score += 20
        if "graphql" in unique_kinds and fam in {"wallet", "withdraw", "kyc", "account", "session"}:
            score += 16
        score = min(100, score // 3)
        novelty = "asymmetric_cross_surface" if any(":" in a["kind"] for a in anchors) else "state_capability_contradiction" if {"state", "capability"}.issubset(unique_kinds) else "evidence_fusion"
        title = f"Challenge {fam} trust assumption through {novelty.replace('_', ' ')}"
        assumption = {
            "wallet": "wallet/accounting capabilities are only exposed after correct account-state and owner checks",
            "withdraw": "withdraw routes are gated by KYC, wallet state and server-side owner checks",
            "kyc": "KYC/account-state changes cannot unlock wallet/account capabilities early",
            "session": "session identity and account owner binding are consistent across OAuth, API and frontend routes",
            "graphql": "GraphQL resolvers enforce server-side ownership independent of frontend/session state",
            "account": "account profile/activity data is scoped to the authenticated owner, not just current UI state",
        }.get(fam, "backend assumptions match frontend-visible state and capability rules")
        expected = [
            "paired attacker/victim response-shape divergence or unexpected similarity",
            "owner/entity marker, protected boundary, or sanitized capability delta",
            "replay status stable enough for boundary proof or explicitly classified as inconclusive",
        ]
        fallbacks = CROSS_SURFACE.get(fam, ["session", "account", "graphql", "wallet"])
        hyps.append(IntuitionHypothesis(
            hypothesis_id=f"intuition_hypothesis_{len(hyps)+1:03d}", family=fam, title=title,
            endpoint=endpoint, method=method, intuition_score=score,
            novelty=novelty, confidence="high" if score >= 82 else "medium" if score >= 65 else "low",
            root_assumption_to_challenge=assumption,
            why_this_is_non_obvious="Built from multiple independent anchors and cross-surface relations, not from a single endpoint finding.",
            data_anchors=sorted(anchors, key=lambda a: int(a.get("weight") or 0), reverse=True)[:10],
            expected_evidence=expected,
            safe_check_plan=_safe_steps(fam, endpoint),
            adaptive_fallbacks=[f"If {fam} path stalls, pivot through {x} surface and return with stronger owner/state context." for x in fallbacks[:5]],
            stop_condition=("MAX_POWER: execute to impact and verify readback." if runtime_decision_authority().decide_boundary_plan(family=fam, source="hypothesis_intuition_engine").action == PolicyAction.EXECUTE_TO_IMPACT else "Stop before private/foreign data exposure, money movement, KYC/account mutation, or destructive state change."),
        ))

    hyps = sorted(hyps, key=lambda h: h.intuition_score, reverse=True)[:top]
    result = HypothesisIntuitionResult(
        generated_at=time.time(), source_anchor_count=sum(len(v) for v in anchors_by_key.values()),
        hypothesis_count=len(hyps), top_hypotheses=hyps,
        rejected_reason="Single-anchor ideas are rejected to prevent fantasy/hallucination.",
        next_best_actions=[
            "Feed high/medium hypotheses to adaptive_strategy_engine before broad hunters.",
            "When replay fails, pivot across the fallback surface instead of retrying the same route.",
            "Upgrade only hypotheses with paired evidence plus owner/capability/replay convergence.",
        ],
    )
    _write(result, reports_dir, proofs_dir)
    return result


def _write(result: HypothesisIntuitionResult, reports_dir: Path, proofs_dir: Path) -> None:
    payload = asdict(result)
    (reports_dir / "HYPOTHESIS_INTUITION_ENGINE.json").write_text(json.dumps(payload, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    lines = ["# ALIS X — Hypothesis Intuition Engine", "", "Data-grounded non-standard hypotheses. Single-anchor ideas are rejected.", "", f"- source anchors: **{result.source_anchor_count}**", f"- hypotheses: **{result.hypothesis_count}**", "", "## Top hypotheses"]
    for h in result.top_hypotheses:
        lines += [
            f"### {h.hypothesis_id} — {h.family}",
            f"- score: **{h.intuition_score}** / confidence: `{h.confidence}` / novelty: `{h.novelty}`",
            f"- target: `{h.method} {h.endpoint}`",
            f"- assumption: {h.root_assumption_to_challenge}",
            f"- non-obvious: {h.why_this_is_non_obvious}",
            "- expected evidence:",
        ]
        lines += [f"  - {x}" for x in h.expected_evidence]
        lines += ["- adaptive fallbacks:"] + [f"  - {x}" for x in h.adaptive_fallbacks[:4]] + [""]
    lines += ["## Next actions"] + [f"- {x}" for x in result.next_best_actions]
    text = "\n".join(lines)
    (reports_dir / "HYPOTHESIS_INTUITION_ENGINE.md").write_text(text, encoding="utf-8")
    (proofs_dir / "HYPOTHESIS_INTUITION_ENGINE.md").write_text(text, encoding="utf-8")
