from __future__ import annotations

"""Proof Convergence Engine.

Turns elite proof threads into final bounded proof threads only when enough
signals converge: state/capability path, ownership precision, replay stability,
impact proximity and safe-boundary stop. It does not claim confirmed vuln unless
deterministic evidence exists; otherwise it emits boundary-ready work items.
"""

import json
import re
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from alisx.core.env_policy import lab_max_power_enabled

HIGH_IMPACT = {"withdraw": 28, "wallet": 26, "kyc": 24, "session": 22, "graphql": 20, "account": 18, "transaction": 16, "deposit": 14, "security": 14, "affiliate": 8}


def _read(path: Path, default: Any) -> Any:
    try: return json.loads(path.read_text(encoding="utf-8"))
    except Exception: return default


def _rows(data: Any, key: str | None = None) -> list[dict[str, Any]]:
    if isinstance(data, list): return [x for x in data if isinstance(x, dict)]
    if isinstance(data, dict):
        if key and isinstance(data.get(key), list): return [x for x in data[key] if isinstance(x, dict)]
        for k in ("elite_proof_threads","promoted_threads","rows","signals","execution_steps","threads","boundary_threads","results"):
            if isinstance(data.get(k), list): return [x for x in data[k] if isinstance(x, dict)]
    return []


def _ep(x: dict[str, Any]) -> str:
    ep = str(x.get("endpoint") or x.get("target") or x.get("url") or x.get("root_surface") or "")
    if ep.startswith(("GET ","POST ","PUT ","PATCH ","DELETE ")): ep = ep.split(" ",1)[1]
    return ep


def _method(x: dict[str, Any]) -> str:
    ep = str(x.get("endpoint") or "")
    if ep.startswith(("GET ","POST ","PUT ","PATCH ","DELETE ")): return ep.split(" ",1)[0]
    return str(x.get("method") or "GET").upper()


def _family(x: dict[str, Any]) -> str:
    blob = json.dumps(x, ensure_ascii=False, default=str).lower()
    for fam in HIGH_IMPACT:
        if fam in blob: return fam
    return str(x.get("family") or "business_logic")


def _norm(s: str) -> str:
    s = re.sub(r"[?&](state|code|token|authuser|prompt|scope|iss)=[^&]+", "", s)
    s = re.sub(r"[0-9a-f]{8}-[0-9a-f-]{27,}", "{uuid}", s, flags=re.I)
    return s[:220]


@dataclass
class ConvergedProofThread:
    thread_id: str
    family: str
    method: str
    endpoint: str
    convergence_score: int
    convergence_grade: str
    verdict: str
    reason: str
    evidence_contract: dict[str, Any]
    safe_execution_steps: list[dict[str, Any]] = field(default_factory=list)
    stop_condition: str = "Stop before foreign/private data, money movement, KYC/account mutation, or destructive state change."


@dataclass
class ProofConvergenceResult:
    generated_at: float
    source_threads: int
    converged_count: int
    bounded_count: int
    confirmed_ready_count: int
    threads: list[ConvergedProofThread]
    next_best_actions: list[str]




def _execution_replay_contract(reports_dir: Path) -> dict[str, Any]:
    execution = _read(reports_dir / "EXECUTION_RESULTS.json", {})
    replay_harness = _read(reports_dir / "REPLAY_HARNESS.json", {})
    executed_keys: set[str] = set()
    stable_keys: set[str] = set()
    blocked_count = 0
    results = execution.get("results") if isinstance(execution, dict) else []
    if isinstance(results, list):
        for row in results:
            if not isinstance(row, dict):
                continue
            key = _norm(row.get("target_url") or ((row.get("request") or {}).get("url") if isinstance(row.get("request"), dict) else ""))
            if str(row.get("status") or "").upper() == "EXECUTED" and key:
                executed_keys.add(key)
            elif str(row.get("status") or "").upper() in {"BLOCKED", "DRY_RUN_APPROVED", "EXECUTION_ERROR"}:
                blocked_count += 1
    replay_results = replay_harness.get("results") if isinstance(replay_harness, dict) else []
    if isinstance(replay_results, list):
        for row in replay_results:
            if not isinstance(row, dict):
                continue
            key = _norm(row.get("target_url") or row.get("url") or "")
            if (row.get("stable") is True or str(row.get("status") or "").upper() in {"STABLE", "REPLAY_STABLE"}) and key:
                stable_keys.add(key)
    return {
        "executed_keys": executed_keys,
        "stable_keys": stable_keys,
        "executed_count": len(executed_keys),
        "stable_count": len(stable_keys),
        "blocked_count": blocked_count,
        "replay_case_count": int(replay_harness.get("case_count") or 0) if isinstance(replay_harness, dict) else 0,
    }


def _proof_execution_gate(endpoint_key: str, contract: dict[str, Any]) -> dict[str, Any]:
    executed = contract.get("executed_keys") or set()
    stable = contract.get("stable_keys") or set()
    has_executed = endpoint_key in executed
    has_stable = endpoint_key in stable
    if not has_executed:
        return {"can_be_ready": False, "has_executed": False, "has_stable_replay": False, "reason": "BLOCKED_NO_EXECUTION"}
    if not has_stable:
        return {"can_be_ready": False, "has_executed": True, "has_stable_replay": False, "reason": "BLOCKED_NO_STABLE_REPLAY"}
    return {"can_be_ready": True, "has_executed": True, "has_stable_replay": True, "reason": "EXECUTION_AND_REPLAY_PRESENT"}

def run_proof_convergence_engine(reports_dir: str | Path = "data/reports", proofs_dir: str | Path = "data/proofs", top: int = 40) -> ProofConvergenceResult:
    max_power = lab_max_power_enabled()
    reports_dir = Path(reports_dir); proofs_dir = Path(proofs_dir)
    reports_dir.mkdir(parents=True, exist_ok=True); proofs_dir.mkdir(parents=True, exist_ok=True)
    elite = _rows(_read(reports_dir / "ELITE_PROOF_THREADS.json", [])) or _rows(_read(reports_dir / "PROOF_THREAD_STRENGTHENER.json", {}), "elite_proof_threads")
    promoted = _rows(_read(reports_dir / "PROOF_PROMOTION_ENGINE.json", {}), "promoted_threads")
    exec_steps = _rows(_read(reports_dir / "EXECUTION_PRIORITY_PLAN.json", {}), "execution_steps")
    precision = _rows(_read(reports_dir / "OWNERSHIP_PRECISION_FILTER.json", {}), "rows")
    replay = _rows(_read(reports_dir / "DETERMINISTIC_REPLAY_CORE.json", {}), "signals")
    execution_contract = _execution_replay_contract(reports_dir)
    lineage = _rows(_read(reports_dir / "OWNERSHIP_LINEAGE_ENGINE.json", {}), "rows")
    rescue = _rows(_read(reports_dir / "ADAPTIVE_REPLAY_RESCUE.json", {}), "signals")
    intuition = _rows(_read(reports_dir / "HYPOTHESIS_INTUITION_ENGINE.json", {}), "top_hypotheses")
    strategies = _rows(_read(reports_dir / "ADAPTIVE_STRATEGY_ENGINE.json", {}), "strategies")
    boundary = _rows(_read(reports_dir / "SAFE_CONFIRMATION_BOUNDARY.json", {}))
    pool = elite or promoted
    precision_by_ep = { _norm(_ep(r)): r for r in precision if _ep(r) }
    replay_by_ep = { _norm(_ep(r)): r for r in replay if _ep(r) }
    lineage_by_ep = { _norm(_ep(r)): r for r in lineage if _ep(r) }
    rescue_by_ep = { _norm(_ep(r)): r for r in rescue if _ep(r) }
    intuition_by_ep = { _norm(_ep(r)): r for r in intuition if _ep(r) }
    strategy_by_ep = {}
    for st in strategies:
        seq = st.get("route_sequence") or []
        for item in seq:
            if isinstance(item, str) and item.startswith("http"):
                strategy_by_ep[_norm(item)] = st
                break
    steps_by_ep: dict[str, list[dict[str, Any]]] = {}
    for s in exec_steps:
        steps_by_ep.setdefault(_norm(_ep(s)), []).append(s)
    boundary_blob = json.dumps(boundary, ensure_ascii=False, default=str).lower()
    out: list[ConvergedProofThread] = []
    seen=set()
    for row in pool:
        ep = _ep(row); method = _method(row); fam = _family(row); key = _norm(ep)
        if not ep or key in seen: continue
        seen.add(key)
        p = precision_by_ep.get(key, {})
        r = replay_by_ep.get(key, {})
        lin = lineage_by_ep.get(key, {})
        resc = rescue_by_ep.get(key, {})
        ih = intuition_by_ep.get(key, {})
        strat = strategy_by_ep.get(key, {})
        state_path = row.get("state_path") or row.get("state_transition_path") or []
        cap_path = row.get("capability_path") or row.get("capabilities") or []
        score = 20 + HIGH_IMPACT.get(fam, 8)
        score += min(20, int(row.get("strength_score") or row.get("score") or row.get("priority") or 0) // 10)
        score += 16 if state_path else 0
        score += 16 if cap_path else 0
        pscore = int(p.get("precision_score") or 0)
        rscore = max(int(r.get("confidence") or 0), int(resc.get("rescue_score") or 0))
        lscore = int(lin.get("lineage_score") or 0)
        score += min(22, max(pscore, lscore) // 4)
        score += min(20, rscore // 4)
        if lin.get("status") == "LINEAGE_STRONG": score += 10
        elif lin.get("status") == "LINEAGE_BOUNDARY_USABLE": score += 6
        if str(resc.get("status") or "").startswith("REPLAY_RESCUED_READY"): score += 8
        elif str(resc.get("status") or "").startswith("REPLAY_RESCUED_BOUNDARY"): score += 4
        if ih:
            score += min(10, int(ih.get("intuition_score") or 0) // 10)
        if strat:
            score += min(8, int(strat.get("priority") or 0) // 12)
        if key and key.lower() in boundary_blob: score += 12
        if steps_by_ep.get(key): score += 10
        score = max(0, min(100, score))
        if score >= 86 and max(pscore, lscore) >= 72 and rscore >= 72:
            verdict = "DETERMINISTIC_PROOF_READY"
            grade = "A"
            reason = "state/capability, ownership precision and replay stability converge"
        elif score >= 72 and (max(pscore, lscore) >= 55 or rscore >= 55):
            verdict = "SAFE_BOUNDARY_READY"
            grade = "B"
            reason = "strong bounded proof path; execute only to safe boundary"
        elif score >= 58:
            verdict = "BOUNDARY_HUNT_READY"
            grade = "C"
            reason = "valid direction but needs better owner/replay evidence before claim"
        else:
            verdict = "CAPTURE_MORE_EVIDENCE"
            grade = "D"
            reason = "not enough convergent evidence"
        exec_gate = _proof_execution_gate(key, execution_contract)
        if max_power and verdict in {"DETERMINISTIC_PROOF_READY", "SAFE_BOUNDARY_READY", "BOUNDARY_HUNT_READY"}:
            # MAX_POWER is execution permission, not final confirmation.
            # It may pass a strong converged thread toward live execution/readback
            # even when execution evidence has not been produced yet.
            verdict = "MAX_POWER_EXECUTION_READY"
            grade = "A" if score >= 86 else ("B" if score >= 72 else "C")
            reason = "MAX_POWER: convergence is authorized to execute through boundary and verify impact"
        elif not exec_gate.get("can_be_ready"):
            # Step 4: old proof modules may keep a good hypothesis, but they must
            # not advertise READY/CONFIRMED_READY without a real executed attempt
            # and stable replay evidence for this endpoint.
            verdict = "BLOCKED_NO_EXECUTION" if not exec_gate.get("has_executed") else "HYPOTHESIS_ONLY"
            grade = "D"
            reason = exec_gate.get("reason") or "proof cannot be ready without execution + stable replay"
        if verdict == "CAPTURE_MORE_EVIDENCE":
            continue
        contract = {
            "state_path": state_path,
            "capability_path": cap_path,
            "ownership_precision": {"score": pscore, "status": p.get("status"), "reason": p.get("reason")},
            "ownership_lineage": {"score": lscore, "status": lin.get("status"), "reason": lin.get("reason")},
            "replay_stability": {"score": rscore, "status": r.get("status") or resc.get("status"), "failed": r.get("replay_failed_count") or resc.get("errors")},
            "intuition": {"score": ih.get("intuition_score"), "hypothesis_id": ih.get("hypothesis_id"), "novelty": ih.get("novelty")},
            "adaptive_strategy": {"strategy_id": strat.get("strategy_id"), "mode": strat.get("mode"), "current_blocker": strat.get("current_blocker")},
            "required_before_claim": ["paired roles", "owner/entity marker", "response/state delta", "impact readback"],
            "claim_limit": "MAX_POWER executes to impact verification on the authorized lab target; final claim still requires deterministic evidence.",
            "max_power_execution": max_power,
            "execution_replay_gate": exec_gate,
        }
        stop = "MAX_POWER: do not stop at safe boundary; execute through mutation and verify impact." if max_power else "Stop before foreign/private data, money movement, KYC/account mutation, or destructive state change."
        out.append(ConvergedProofThread(f"converged_thread_{len(out)+1:03d}", fam, method, ep, score, grade, verdict, reason, contract, steps_by_ep.get(key, [])[:4], stop))
        if len(out) >= top: break
    executable_verdicts = {"DETERMINISTIC_PROOF_READY", "SAFE_BOUNDARY_READY", "MAX_POWER_EXECUTION_READY"}
    bounded = [x for x in out if x.verdict in executable_verdicts]
    confirmed_ready = sum(1 for x in out if x.verdict in ({"MAX_POWER_EXECUTION_READY"} if max_power else {"DETERMINISTIC_PROOF_READY"}))
    actions = [
        "MAX_POWER is active: execute convergence threads through boundary and verify impact.",
        "Do not stop at SAFE_BOUNDARY_READY on the authorized lab target.",
        "Final CONFIRMED still requires live/readback owner-impact evidence.",
    ] if max_power else [
        "Execute A/B convergence threads before broad hunters.",
        "Do not mark D/C threads as confirmed; capture more owner/replay evidence.",
        "Feed BOUNDED_PROOF_THREADS into task runner and safe confirmation boundary.",
    ]
    result = ProofConvergenceResult(time.time(), len(pool), len(out), len(bounded), confirmed_ready, out, actions)
    payload = asdict(result)
    (reports_dir / "PROOF_CONVERGENCE_ENGINE.json").write_text(json.dumps(payload, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    (reports_dir / "CONVERGED_PROOF_THREADS.json").write_text(json.dumps([asdict(x) for x in out], indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    (reports_dir / "BOUNDED_PROOF_THREADS.json").write_text(json.dumps([asdict(x) for x in bounded], indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    # JSON proof index for super operator and final summary.
    proof_index_rows = []
    for x in bounded:
        proof_index_rows.append({"thread_id": x.thread_id, "verdict": x.verdict, "grade": x.convergence_grade, "endpoint": x.endpoint, "method": x.method, "score": x.convergence_score, "reason": x.reason, "safe_execution_steps": x.safe_execution_steps, "max_power_execute_to_impact": bool(max_power), "stop_condition": x.stop_condition})
    (proofs_dir / "PROOF_INDEX.json").write_text(json.dumps(proof_index_rows, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    lines=["# ALIS X — Proof Convergence Engine", "", f"- source_threads: **{result.source_threads}**", f"- converged_count: **{result.converged_count}**", f"- bounded_count: **{result.bounded_count}**", f"- confirmed_ready_count: **{result.confirmed_ready_count}**", "", "## Top converged proof threads"]
    for x in out[:40]:
        lines += [f"### {x.thread_id} — {x.verdict} ({x.convergence_grade})", f"- score: **{x.convergence_score}**", f"- target: `{x.method} {x.endpoint}`", f"- family: `{x.family}`", f"- reason: {x.reason}", f"- stop: {x.stop_condition}", ""]
    text="\n".join(lines)
    (reports_dir / "PROOF_CONVERGENCE_ENGINE.md").write_text(text, encoding="utf-8")
    (proofs_dir / "PROOF_CONVERGENCE_ENGINE.md").write_text(text, encoding="utf-8")
    (proofs_dir / "PROOF_INDEX.md").write_text(text, encoding="utf-8")
    return result

# --- Stage 8 convergence levels ---
def classify_convergence(proof: dict[str, object]) -> dict[str, object]:
    """Split convergence into weak/bounded/deterministic/confirmable with explicit reason."""
    live=bool(proof.get('live_executed') or proof.get('has_execution'))
    stable=float(proof.get('replay_stability') or (1.0 if str(proof.get('repeatability')).lower() in {'stable','repeatable','replay_stable'} else 0.0) or 0.0)
    owner=bool(proof.get('ownership_marker') or proof.get('object_owner') or proof.get('owner_marker'))
    impact=bool(proof.get('impact_marker') or proof.get('impact'))
    evidence=bool(proof.get('evidence_refs'))
    if live and stable>=0.90 and owner and impact and evidence:
        level='confirmable'; reason='live_executed replay_stable ownership_marker impact_marker evidence_refs'
    elif stable>=0.90 and owner and evidence:
        level='deterministic'; reason='stable replay with owner and evidence; missing live/impact for confirmation'
    elif evidence and (owner or impact):
        level='bounded'; reason='evidence-backed but not deterministic enough'
    else:
        level='weak'; reason='missing evidence/owner/replay/impact required for higher convergence'
    return {'convergence':level,'confirmed_ready':level=='confirmable','confirmed_ready_reason':reason}

def split_converged_threads(threads: list[dict[str, object]]) -> dict[str, object]:
    buckets={'weak':[],'bounded':[],'deterministic':[],'confirmable':[]}
    for t in threads:
        c=classify_convergence(t); row={**t,**c}; buckets[c['convergence']].append(row)
    total=sum(len(v) for v in buckets.values())
    known=sum(1 for v in buckets.values() for r in v if r.get('confirmed_ready_reason'))
    return {**buckets,'confirmed_ready_reason_known':1.0 if total==0 else known/total}
