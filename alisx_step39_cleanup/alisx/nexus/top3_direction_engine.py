
from __future__ import annotations

"""Top-3 Direction Engine.

Compresses universal hunting output into three concrete, bounded directions. If
no large bug is obvious, it deliberately descends to micro-signals and builds a
small-step escalation path toward the strongest safe boundary.

Read-only: creates plans and proof threads only; it does not execute requests.
"""

import json
import time
from collections import defaultdict
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from alisx.core.policy_authority import runtime_decision_authority, PolicyAction

IMPACT = {
    "withdraw": 120, "wallet": 116, "kyc": 112, "security": 104, "session": 98,
    "transaction": 94, "deposit": 90, "account": 86, "graphql": 84, "affiliate": 76,
    "state": 92, "capability": 94, "business_logic": 60,
}


def _read(path: Path, default: Any) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return default


def _signals(data: Any) -> list[dict[str, Any]]:
    if isinstance(data, dict) and isinstance(data.get("top_signals"), list):
        return [x for x in data["top_signals"] if isinstance(x, dict)]
    if isinstance(data, list):
        return [x for x in data if isinstance(x, dict)]
    return []


@dataclass
class DirectionStep:
    step: int
    objective: str
    input_needed: list[str]
    allowed_action: str
    stop_condition: str


@dataclass
class HuntDirection:
    direction_id: str
    family: str
    title: str
    score: int
    confidence: str
    mode: str
    why_selected: str
    seed_signals: list[str] = field(default_factory=list)
    endpoints: list[str] = field(default_factory=list)
    steps: list[DirectionStep] = field(default_factory=list)
    safe_boundary_goal: str = "Reach highest safe confirmation point without exposing private/foreign data or causing mutation/money movement."


@dataclass
class Top3DirectionResult:
    generated_at: float
    universal_mode: str
    selected_count: int
    directions: list[HuntDirection]
    fallback_strategy: str
    next_best_actions: list[str]


def _steps_for(family: str, mode: str) -> list[DirectionStep]:
    policy = runtime_decision_authority().decide_boundary_plan(family=family, source="top3_direction_engine")
    base = [
        DirectionStep(1, "Lock the smallest reliable signal", ["micro signal", "role", "endpoint/status evidence"], "read captured evidence", "missing evidence or role context"),
        DirectionStep(2, "Pair attacker/victim behavior", ["same normalized endpoint or same state/capability"], "paired comparison using captured or executable evidence", "route/state cannot be paired"),
        DirectionStep(3, "Attach state transition", ["source state", "target state", "gate/precondition marker"], "semantic mapping through canonical policy", "no state relation exists"),
        DirectionStep(4, "Attach capability unlock", ["capability edge", "guarded capability", "expected restriction"], "planning through RuntimeDecisionAuthority", "no higher capability relation"),
    ]
    if policy.action == PolicyAction.EXECUTE_TO_IMPACT:
        return base + [
            DirectionStep(5, "Materialize smallest executable proof step", ["method", "url", "body if mutating", "actor/session"], "MAX_POWER executable materialization", "missing executable request"),
            DirectionStep(6, "Execute to impact and verify readback", ["execution result", "readback", "attacker/victim delta"], "MAX_POWER execute_to_impact under canonical policy", "readback or execution missing"),
        ]
    return base + [
        DirectionStep(5, "Escalate one small safe step", ["stronger marker", "owner/entity/capability evidence"], "bounded read-safe check only", "private data, destructive state, KYC mutation or money movement would be next"),
        DirectionStep(6, "Write maximum safe-boundary proof", ["micro path", "state/capability path", "safe stop rationale"], "report only", "always stop before violation"),
    ]


def run_top3_direction_engine(reports_dir: str | Path = "data/reports", proofs_dir: str | Path = "data/proofs", top: int = 3) -> Top3DirectionResult:
    reports_dir = Path(reports_dir); proofs_dir = Path(proofs_dir)
    reports_dir.mkdir(parents=True, exist_ok=True); proofs_dir.mkdir(parents=True, exist_ok=True)
    micro = _signals(_read(reports_dir / "MICRO_SIGNAL_HUNTER.json", {}))
    state = _read(reports_dir / "STATE_GRAPH_ENGINE.json", {})
    cap = _read(reports_dir / "CAPABILITY_GRAPH.json", {})
    empty = _read(reports_dir / "EMPTY_ACCOUNT_STRATEGY.json", {})

    groups: dict[str, dict[str, Any]] = defaultdict(lambda: {"score": 0, "signals": [], "endpoints": set(), "types": set()})
    for s in micro:
        fam = str(s.get("family") or "business_logic")
        strength = int(float(s.get("strength") or 0))
        roles = s.get("roles") or []
        bonus = 25 if {"attacker", "victim"}.issubset(set(roles)) else 0
        bonus += 20 if s.get("state_hint") else 0
        bonus += 20 if s.get("capability_hint") else 0
        bonus += 15 if "boundary" in str(s.get("signal_type", "")).lower() else 0
        groups[fam]["score"] += strength + IMPACT.get(fam, 55) + bonus
        groups[fam]["signals"].append(s)
        groups[fam]["endpoints"].add(str(s.get("endpoint") or "unknown"))
        groups[fam]["types"].add(str(s.get("signal_type") or "unknown"))

    # Add state/capability pressure even if micro signals are weak.
    if isinstance(state, dict):
        for tr in state.get("transitions") or []:
            fam = "state"
            groups[fam]["score"] += int(tr.get("priority") or 80) + IMPACT["state"]
            groups[fam]["signals"].append({"signal_id": tr.get("transition_id", "state"), "signal_type": "state_transition", "endpoint": "state://" + str(tr.get("source")) + "->" + str(tr.get("target")), "family": "state"})
            groups[fam]["endpoints"].add("state://" + str(tr.get("source")) + "->" + str(tr.get("target")))
            groups[fam]["types"].add("state_transition")
    if isinstance(cap, dict):
        for edge in cap.get("edges") or []:
            fam = "capability"
            groups[fam]["score"] += int(edge.get("priority") or 80) + IMPACT["capability"]
            groups[fam]["signals"].append({"signal_id": edge.get("edge_id", "capability"), "signal_type": "capability_edge", "endpoint": "capability://" + str(edge.get("source")) + "->" + str(edge.get("target")), "family": "capability"})
            groups[fam]["endpoints"].add("capability://" + str(edge.get("source")) + "->" + str(edge.get("target")))
            groups[fam]["types"].add("capability_edge")
    account_mode = str((state or {}).get("account_mode") or (cap or {}).get("account_surface") or (empty or {}).get("mode") or "universal")

    directions: list[HuntDirection] = []
    for fam, row in sorted(groups.items(), key=lambda kv: kv[1]["score"], reverse=True)[:max(1, top)]:
        sigs = sorted(row["signals"], key=lambda s: int(float(s.get("strength") or s.get("priority") or 0)), reverse=True)[:8]
        mode = "micro_escalation" if len(sigs) and row["score"] < 1500 else "directed_boundary_hunt"
        if "empty" in account_mode.lower() or "pre_kyc" in account_mode.lower():
            mode = "empty_account_micro_escalation"
        directions.append(HuntDirection(
            direction_id=f"direction_{len(directions)+1:02d}", family=fam,
            title=f"{fam} direction: escalate smallest reliable signals into state/capability boundary",
            score=int(row["score"]), confidence="high" if row["score"] > 2600 else "medium" if row["score"] > 1000 else "low",
            mode=mode,
            why_selected=f"Selected from {len(row['signals'])} micro/state/capability signals; signal types={sorted(row['types'])[:6]}",
            seed_signals=[str(s.get("signal_id") or s.get("transition_id") or s.get("edge_id") or "seed") for s in sigs],
            endpoints=sorted(row["endpoints"], key=len)[:12], steps=_steps_for(fam, mode),
        ))
    if not directions:
        directions.append(HuntDirection(
            direction_id="direction_01", family="onboarding", title="Fallback empty/sparse account onboarding hunt",
            score=500, confidence="low", mode="fallback_micro_escalation",
            why_selected="No strong signals; start from OAuth/session/pre-KYC crumbs and collect one stronger marker per step.",
            seed_signals=[], endpoints=[], steps=_steps_for("onboarding", "fallback"),
        ))
    result = Top3DirectionResult(
        generated_at=time.time(), universal_mode=account_mode, selected_count=len(directions), directions=directions,
        fallback_strategy="If top directions do not produce a boundary-ready thread, descend to weaker micro-signals instead of ending the run.",
        next_best_actions=[
            "Walk direction_01 first until stop condition, then direction_02/03; do not branch into all endpoints equally.",
            "For empty accounts, prioritize OAuth/session/pre-KYC/wallet-activation capability jumps.",
            "Promote every valid micro-step into boundary_ladder v2 and unified memory.",
        ],
    )
    _write(result, reports_dir, proofs_dir)
    return result


def _write(result: Top3DirectionResult, reports_dir: Path, proofs_dir: Path) -> None:
    data = asdict(result)
    (reports_dir / "TOP3_DIRECTION_ENGINE.json").write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    lines = ["# ALIS X — Top-3 Direction Engine", "", "Universal hunt compressed into three concrete bounded directions.", "", f"- universal mode: `{result.universal_mode}`", f"- selected: **{result.selected_count}**", "", "## Directions"]
    for d in result.directions:
        lines += [f"### {d.direction_id} — `{d.family}`", f"- score: **{d.score}**", f"- confidence: `{d.confidence}`", f"- mode: `{d.mode}`", f"- why: {d.why_selected}", f"- safe boundary goal: {d.safe_boundary_goal}", "", "#### Seed endpoints"]
        lines += [f"- `{e}`" for e in d.endpoints[:10]] or ["- none"]
        lines += ["", "#### Steps"]
        for st in d.steps:
            lines.append(f"{st.step}. **{st.objective}** — allowed: {st.allowed_action}; stop: {st.stop_condition}")
        lines.append("")
    lines += ["## Fallback", result.fallback_strategy, "", "## Next actions"] + [f"- {x}" for x in result.next_best_actions]
    text = "\n".join(lines)
    (reports_dir / "TOP3_DIRECTION_ENGINE.md").write_text(text, encoding="utf-8")
    (proofs_dir / "TOP3_DIRECTION_ENGINE.md").write_text(text, encoding="utf-8")
