from __future__ import annotations

"""Adaptive strategy engine for ALIS X.

Turns intuition hypotheses into bounded strategy mutations. It is a planning
organ only: it cannot execute requests directly. The organism_action_gate and
existing bounded executor remain the only route to action.
"""

import json
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from alisx.core.env_policy import lab_max_power_enabled
from alisx.core.policy_authority import runtime_decision_authority, PolicyAction
from typing import Any


def _read(path: Path, default: Any) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return default


def _rows(data: Any, key: str | None = None) -> list[dict[str, Any]]:
    if isinstance(data, list):
        return [x for x in data if isinstance(x, dict)]
    if isinstance(data, dict):
        if key and isinstance(data.get(key), list):
            return [x for x in data[key] if isinstance(x, dict)]
        for k in ("top_hypotheses", "threads", "signals", "directions", "execution_steps", "rows"):
            if isinstance(data.get(k), list):
                return [x for x in data[k] if isinstance(x, dict)]
    return []


def _endpoint(x: dict[str, Any]) -> str:
    return str(x.get("endpoint") or x.get("target") or x.get("url") or "")


@dataclass
class AdaptiveStrategyPath:
    strategy_id: str
    source_hypothesis: str
    family: str
    priority: int
    mode: str
    current_blocker: str
    route_sequence: list[str] = field(default_factory=list)
    mutation_steps: list[dict[str, str]] = field(default_factory=list)
    success_evidence: list[str] = field(default_factory=list)
    stop_condition: str = "policy_authority_runtime"


@dataclass
class AdaptiveStrategyResult:
    generated_at: float
    strategy_count: int
    strategies: list[AdaptiveStrategyPath]
    blocked_routes: list[str]
    next_best_actions: list[str]


def run_adaptive_strategy_engine(
    reports_dir: str | Path = "data/reports",
    proofs_dir: str | Path = "data/proofs",
    top: int = 18,
) -> AdaptiveStrategyResult:
    reports_dir = Path(reports_dir); proofs_dir = Path(proofs_dir)
    reports_dir.mkdir(parents=True, exist_ok=True); proofs_dir.mkdir(parents=True, exist_ok=True)
    hyps = _rows(_read(reports_dir / "HYPOTHESIS_INTUITION_ENGINE.json", {}), "top_hypotheses")
    replay = _read(reports_dir / "ASYNC_BROWSER_STABILITY.json", {})
    det = _rows(_read(reports_dir / "DETERMINISTIC_REPLAY_CORE.json", {}), "signals")
    rescue = _rows(_read(reports_dir / "ADAPTIVE_REPLAY_RESCUE.json", {}), "signals")
    top3 = _rows(_read(reports_dir / "TOP3_DIRECTION_ENGINE.json", {}), "directions")
    conv = _rows(_read(reports_dir / "CONVERGED_PROOF_THREADS.json", []))
    blockers = [str(x) for x in (replay.get("blockers") or [])] if isinstance(replay, dict) else []
    blocked_routes = []
    for r in det + rescue:
        status = str(r.get("status") or "").upper()
        if "UNSTABLE" in status or "ERROR" in status or "WEAK" in status:
            ep = _endpoint(r)
            if ep:
                blocked_routes.append(ep)
    strategies: list[AdaptiveStrategyPath] = []
    direction_by_family = {str(d.get("family") or ""): d for d in top3}
    conv_by_family: dict[str, int] = {}
    for c in conv:
        fam = str(c.get("family") or "business_logic")
        conv_by_family[fam] = conv_by_family.get(fam, 0) + 1
    for h in hyps[:top]:
        fam = str(h.get("family") or "business_logic")
        ep = str(h.get("endpoint") or "")
        fallbacks = [str(x) for x in h.get("adaptive_fallbacks") or []]
        direction = direction_by_family.get(fam, {})
        priority = int(h.get("intuition_score") or 50) + min(20, conv_by_family.get(fam, 0) * 2)
        if any(b for b in blockers if "replay" in b.lower()) or blocked_routes:
            mode = "replay_aware_pivot"
            current_blocker = "; ".join(blockers[:2]) or "weak/unstable replay evidence"
        elif direction:
            mode = "top3_direction_pressure"
            current_blocker = "needs stronger proof upgrade path"
        else:
            mode = "hypothesis_first_probe"
            current_blocker = "needs first bounded confirmation"
        sequence = [ep] if ep else []
        # Convert natural fallback text into cross-surface route labels without inventing concrete URLs.
        for fb in fallbacks[:5]:
            tail = fb.split(" through ")[-1].split(" surface")[0].strip() if " through " in fb else fb[:40]
            if tail and tail not in sequence:
                sequence.append(f"surface://{tail}")
        if direction:
            for e in direction.get("endpoints") or []:
                if e and e not in sequence:
                    sequence.append(str(e))
        policy = runtime_decision_authority().decide_boundary_plan(family=fam, source="adaptive_strategy_engine")
        if policy.action == PolicyAction.EXECUTE_TO_IMPACT:
            steps = [
                {"step": "1", "action": "preserve_current_evidence", "allowed": "reports/capture + executable envelope candidates", "why": "avoid repeating stale proof attempts"},
                {"step": "2", "action": "pivot_if_replay_unstable", "allowed": "switch to fallback surface and materialize once", "why": "do not hammer same failing route"},
                {"step": "3", "action": "re_enter_primary_surface_with_context", "allowed": "MAX_POWER executable paired check through canonical policy", "why": "return to main hypothesis with stronger state/owner context"},
                {"step": "4", "action": "execute_to_impact_and_readback", "allowed": "controlled lab execution + before/after readback", "why": "finish proof instead of report-only boundary"},
            ]
        else:
            steps = [
                {"step": "1", "action": "preserve_current_evidence", "allowed": "reports/capture only", "why": "avoid repeating stale proof attempts"},
                {"step": "2", "action": "pivot_if_replay_unstable", "allowed": "switch to fallback surface; no mutation", "why": "do not hammer same failing route"},
                {"step": "3", "action": "re-enter_primary_surface_with_context", "allowed": "bounded read-safe paired check", "why": "return to main hypothesis with stronger state/owner context"},
                {"step": "4", "action": "upgrade_or_stop", "allowed": "write proof or inconclusive verdict", "why": "no endless loops"},
            ]
        evidence = [
            "paired attacker/victim route or state comparison",
            "sanitized response delta or protected boundary",
            "owner/lineage marker OR explicit reason why marker cannot be safely obtained",
            "replay-ready/rescued status sufficient for boundary proof",
        ]
        strategies.append(AdaptiveStrategyPath(
            strategy_id=f"adaptive_strategy_{len(strategies)+1:03d}", source_hypothesis=str(h.get("hypothesis_id") or "unknown"),
            family=fam, priority=min(100, priority), mode=mode, current_blocker=current_blocker,
            route_sequence=sequence[:10], mutation_steps=steps, success_evidence=evidence,
            stop_condition=("MAX_POWER: execute to impact and verify readback." if policy.action == PolicyAction.EXECUTE_TO_IMPACT else "Stop before private/foreign data, money movement, KYC/account mutation, or destructive state change."),
        ))
    strategies = sorted(strategies, key=lambda s: s.priority, reverse=True)[:top]
    result = AdaptiveStrategyResult(time.time(), len(strategies), strategies, blocked_routes[:30], (
        [
            "MAX_POWER: route adaptive strategies to materialization/executor/readback through the canonical policy authority.",
            "When a route fails replay, pivot surface and return; do not repeat the same route blindly.",
            "Return INCONCLUSIVE when execution/readback is missing; never downgrade execute-to-impact into report-only.",
        ] if lab_max_power_enabled() else [
            "Run adaptive strategies through organism_action_gate only; do not execute directly.",
            "When a route fails replay, pivot surface and return; do not repeat the same route blindly.",
            "Stop with INCONCLUSIVE_BOUNDARY if no new evidence appears after the planned mutation steps.",
        ]
    ))
    _write(result, reports_dir, proofs_dir)
    return result


def _write(result: AdaptiveStrategyResult, reports_dir: Path, proofs_dir: Path) -> None:
    payload = asdict(result)
    (reports_dir / "ADAPTIVE_STRATEGY_ENGINE.json").write_text(json.dumps(payload, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    (proofs_dir / "ADAPTIVE_STRATEGY_ENGINE.json").write_text(json.dumps(payload, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    lines = ["# ALIS X — Adaptive Strategy Engine", "", "Bounded strategy mutations from data-grounded intuition.", "", f"- strategies: **{result.strategy_count}**", "", "## Strategies"]
    for s in result.strategies:
        lines += [f"### {s.strategy_id} — {s.family}", f"- priority: **{s.priority}**", f"- mode: `{s.mode}`", f"- blocker: {s.current_blocker}", "- route sequence:"]
        lines += [f"  - `{x}`" for x in s.route_sequence[:8]] or ["  - none"]
        lines += ["- mutation steps:"] + [f"  - {m['step']}. {m['action']} — {m['why']}" for m in s.mutation_steps] + [""]
    lines += ["## Next actions"] + [f"- {x}" for x in result.next_best_actions]
    text = "\n".join(lines)
    (reports_dir / "ADAPTIVE_STRATEGY_ENGINE.md").write_text(text, encoding="utf-8")
    (proofs_dir / "ADAPTIVE_STRATEGY_ENGINE.md").write_text(text, encoding="utf-8")
