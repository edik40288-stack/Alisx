from __future__ import annotations

"""Post-capture quality gate.

Unlike release_gate, this evaluates a real run after traffic exists. It is strict
about failed stages, noise pressure, GraphQL classification quality, duplicate
report rows and proof/boundary readiness.
"""

import json
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any


def _read(path: Path, default: Any) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return default


@dataclass
class QualityCheck:
    name: str
    status: str
    detail: str
    weight: int = 1


@dataclass
class PostCaptureQualityGate:
    generated_at: float
    verdict: str
    score: int
    checks: list[QualityCheck] = field(default_factory=list)
    blockers: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    next_actions: list[str] = field(default_factory=list)


def _add(res: PostCaptureQualityGate, name: str, status: str, detail: str, weight: int = 1) -> None:
    res.checks.append(QualityCheck(name, status, detail, weight))
    if status == "BLOCKER":
        res.blockers.append(f"{name}: {detail}")
    elif status == "WARN":
        res.warnings.append(f"{name}: {detail}")


def run_post_capture_quality_gate(reports_dir: str | Path = "data/reports", proofs_dir: str | Path = "data/proofs") -> PostCaptureQualityGate:
    reports_dir = Path(reports_dir); proofs_dir = Path(proofs_dir)
    res = PostCaptureQualityGate(generated_at=time.time(), verdict="UNKNOWN", score=100)
    audit = _read(reports_dir / "PIPELINE_AUDIT.json", {})
    full = _read(reports_dir / "FULL_AUTO_SUMMARY.json", {})
    gql = _read(reports_dir / "GRAPHQL_OPERATION_INVENTORY.json", [])
    memory = _read(reports_dir / "UNIFIED_MEMORY.json", {})
    ownership = _read(reports_dir / "OWNERSHIP_PROOF_ENGINE.json", [])
    boundary = _read(reports_dir / "SAFE_CONFIRMATION_BOUNDARY.json", {})
    prod = _read(reports_dir / "PRODUCTION_READINESS.json", {})
    noise = _read(reports_dir / "ADAPTIVE_NOISE_SUPPRESSION.json", {})
    state_graph = _read(reports_dir / "STATE_GRAPH_ENGINE.json", {})
    capability_graph = _read(reports_dir / "CAPABILITY_GRAPH.json", {})
    ladder = _read(reports_dir / "BOUNDARY_LADDER.json", [])
    micro = _read(reports_dir / "MICRO_SIGNAL_HUNTER.json", {})
    top3 = _read(reports_dir / "TOP3_DIRECTION_ENGINE.json", {})
    proof_promotion = _read(reports_dir / "PROOF_PROMOTION_ENGINE.json", {})
    proof_strengthener = _read(reports_dir / "PROOF_THREAD_STRENGTHENER.json", {})
    hands_audit = _read(reports_dir / "HANDS_STRENGTH_AUDIT.json", {})
    elite_threads = _read(reports_dir / "ELITE_PROOF_THREADS.json", [])
    execution_priority = _read(reports_dir / "EXECUTION_PRIORITY_PLAN.json", {})
    convergence = _read(reports_dir / "PROOF_CONVERGENCE_ENGINE.json", {})
    precision_filter = _read(reports_dir / "OWNERSHIP_PRECISION_FILTER.json", {})
    replay_core = _read(reports_dir / "DETERMINISTIC_REPLAY_CORE.json", {})
    paired_guard = _read(reports_dir / "PAIRED_CAPTURE_GUARD.json", {})
    freshness_guard = _read(reports_dir / "REPORT_FRESHNESS_GUARD.json", {})
    async_stability = _read(reports_dir / "ASYNC_BROWSER_STABILITY.json", {})

    paired_verdict = paired_guard.get("verdict") if isinstance(paired_guard, dict) else None
    paired_score = int(paired_guard.get("score") or 0) if isinstance(paired_guard, dict) else 0
    paired_blockers = paired_guard.get("blockers") or [] if isinstance(paired_guard, dict) else []
    paired_routes = int(paired_guard.get("route_pairs") or 0) if isinstance(paired_guard, dict) else 0
    paired_roles = paired_guard.get("roles") if isinstance(paired_guard, dict) and isinstance(paired_guard.get("roles"), dict) else {}
    roles = audit.get("roles") or paired_roles or {}
    request_count = int(audit.get("request_count") or sum(int(v or 0) for v in paired_roles.values()) or 0)
    if request_count <= 0:
        _add(res, "capture_present", "BLOCKER", "no requests in audit or paired capture guard", 30)
    elif roles.get("attacker", 0) and roles.get("victim", 0) and paired_verdict == "PAIRING_READY":
        _add(res, "dual_role_capture", "OK", f"attacker={roles.get('attacker',0)} victim={roles.get('victim',0)} paired_routes={paired_routes} score={paired_score}", 10)
    elif roles.get("attacker", 0) and roles.get("victim", 0):
        _add(res, "dual_role_capture", "WARN", f"roles present but pairing weak: roles={roles} paired_routes={paired_routes} score={paired_score} blockers={paired_blockers}", 18)
    else:
        _add(res, "dual_role_capture", "BLOCKER", f"roles={roles} paired_guard={paired_verdict} blockers={paired_blockers}", 30)

    if isinstance(freshness_guard, dict) and freshness_guard.get("quarantined_count"):
        _add(res, "report_freshness", "OK", f"quarantined stale reports={freshness_guard.get('quarantined_count')}", 7)
    elif isinstance(freshness_guard, dict) and freshness_guard.get("verdict"):
        _add(res, "report_freshness", "OK", str(freshness_guard.get("verdict")), 4)

    if isinstance(async_stability, dict) and async_stability.get("blockers"):
        _add(res, "browser_async_stability", "BLOCKER", ", ".join(async_stability.get("blockers")[:5]), 15)
    elif isinstance(async_stability, dict) and async_stability.get("warnings"):
        _add(res, "browser_async_stability", "WARN", ", ".join(async_stability.get("warnings")[:5]), 6)
    elif isinstance(async_stability, dict) and async_stability.get("verdict"):
        _add(res, "browser_async_stability", "OK", str(async_stability.get("verdict")), 5)

    failed = []
    for st in full.get("stages", []) if isinstance(full, dict) else []:
        if isinstance(st, dict) and st.get("status") not in {None, "OK", "SKIPPED_DUPLICATE"}:
            failed.append(f"{st.get('name')}:{st.get('status')}")
    if failed:
        _add(res, "stage_errors", "BLOCKER", ", ".join(failed[:12]), 30)
    else:
        _add(res, "stage_errors", "OK", "no stage errors", 10)

    blockers = set(audit.get("blockers") or [])
    if "HIGH_NOISE_RATIO" in blockers:
        if noise and float(noise.get("noise_ratio_filtered") or 1.0) < float(noise.get("noise_ratio_raw") or 1.0):
            _add(res, "noise_pressure", "WARN", "raw capture noisy but adaptive filtered copy reduced pressure", 6)
        else:
            _add(res, "noise_pressure", "BLOCKER", "HIGH_NOISE_RATIO without effective pre-filter", 14)
    else:
        _add(res, "noise_pressure", "OK", "noise ratio acceptable", 5)

    unknown = 0; classified = 0; sensitive = 0
    if isinstance(gql, list):
        for r in gql:
            if not isinstance(r, dict):
                continue
            risks = r.get("risks") or r.get("risk_buckets") or []
            sensitivity = str(r.get("sensitivity") or "")
            if not risks or all(str(x).lower() in {"unknown", "unknown_guarded"} for x in risks):
                unknown += 1
            else:
                classified += 1
            if sensitivity and sensitivity != "low":
                sensitive += 1
    if gql and unknown > classified:
        _add(res, "graphql_classification", "WARN", f"unknown={unknown} classified={classified}", 8)
    elif gql:
        _add(res, "graphql_classification", "OK", f"classified={classified} sensitive={sensitive}", 6)
    else:
        _add(res, "graphql_classification", "WARN", "no GraphQL inventory records", 4)


    state_transitions = len(state_graph.get("transitions") or []) if isinstance(state_graph, dict) else 0
    state_mode = state_graph.get("account_mode") if isinstance(state_graph, dict) else None
    if state_transitions:
        _add(res, "state_graph", "OK", f"mode={state_mode} transitions={state_transitions}", 8)
    elif request_count:
        _add(res, "state_graph", "WARN", "no state transitions detected; capture may be endpoint-heavy or state model needs tuning", 8)

    cap_count = len(capability_graph.get("capabilities") or []) if isinstance(capability_graph, dict) else 0
    cap_edges = len(capability_graph.get("edges") or []) if isinstance(capability_graph, dict) else 0
    cap_surface = capability_graph.get("account_surface") if isinstance(capability_graph, dict) else None
    if cap_count and cap_edges:
        _add(res, "capability_graph", "OK", f"surface={cap_surface} capabilities={cap_count} edges={cap_edges}", 8)
    elif cap_count:
        _add(res, "capability_graph", "WARN", f"capabilities={cap_count} but no edges; need richer transition capture", 6)
    elif request_count:
        _add(res, "capability_graph", "WARN", "no capabilities detected", 8)

    micro_count = int(micro.get("total_signals") or len(micro.get("top_signals") or [])) if isinstance(micro, dict) else 0
    direction_count = int(top3.get("selected_count") or len(top3.get("directions") or [])) if isinstance(top3, dict) else 0
    if micro_count and direction_count >= 1:
        _add(res, "universal_hunt_top3", "OK", f"micro_signals={micro_count} top3_directions={direction_count}", 8)
    elif request_count:
        _add(res, "universal_hunt_top3", "WARN", f"micro_signals={micro_count} top3_directions={direction_count}; fallback direction selection weak", 8)

    ladder_count = len(ladder) if isinstance(ladder, list) else 0
    if ladder_count:
        _add(res, "boundary_ladder_v2", "OK", f"ladders={ladder_count}", 7)
    elif request_count:
        _add(res, "boundary_ladder_v2", "WARN", "no boundary ladders generated", 7)

    duplicate_rows = int(memory.get("duplicate_rows") or 0) if isinstance(memory, dict) else 0
    if duplicate_rows > 500:
        _add(res, "global_dedupe", "WARN", f"duplicate report rows={duplicate_rows}; queue/proof compaction required", 8)
    else:
        _add(res, "global_dedupe", "OK", f"duplicate report rows={duplicate_rows}", 4)

    candidate_count = 0
    if isinstance(ownership, list):
        candidate_count = sum(1 for x in ownership if isinstance(x, dict) and "BOUNDARY" in str(x.get("verdict", "")))
    elif isinstance(ownership, dict):
        rows = ownership.get("results") or ownership.get("findings") or []
        candidate_count = sum(1 for x in rows if isinstance(x, dict) and "BOUNDARY" in str(x.get("verdict", "")))
    boundary_threads = len(boundary.get("threads") or boundary.get("boundary_threads") or []) if isinstance(boundary, dict) else 0
    if candidate_count and not boundary_threads:
        _add(res, "boundary_promotion", "WARN", f"ownership candidates={candidate_count} but boundary threads={boundary_threads}", 10)
    elif candidate_count:
        _add(res, "boundary_promotion", "OK", f"ownership candidates={candidate_count} boundary_threads={boundary_threads}", 7)
    else:
        _add(res, "boundary_promotion", "WARN", "no ownership boundary candidates", 7)

    prod_score = int(prod.get("score") or prod.get("readiness_score") or 0) if isinstance(prod, dict) else 0
    if prod_score and prod_score < 70:
        _add(res, "production_readiness_alignment", "WARN", f"production readiness score={prod_score}/100", 8)
    elif prod_score:
        _add(res, "production_readiness_alignment", "OK", f"production readiness score={prod_score}/100", 5)

    promoted_count = int(proof_promotion.get("promoted_count") or len(proof_promotion.get("promoted_threads") or [])) if isinstance(proof_promotion, dict) else 0
    elite_count = len(elite_threads) if isinstance(elite_threads, list) else 0
    deterministic_ready = int(proof_strengthener.get("deterministic_ready") or hands_audit.get("deterministic_ready") or 0) if isinstance(proof_strengthener, dict) else 0
    hands_strength = int(hands_audit.get("hands_strength_score") or execution_priority.get("hands_strength_score") or 0) if isinstance(hands_audit, dict) else 0
    execution_steps = int(execution_priority.get("step_count") or len(execution_priority.get("execution_steps") or [])) if isinstance(execution_priority, dict) else 0
    if elite_count and deterministic_ready and hands_strength >= 80 and execution_steps:
        _add(res, "elite_hands", "OK", f"promoted={promoted_count} elite={elite_count} deterministic_ready={deterministic_ready} hands={hands_strength}/100 steps={execution_steps}", 12)
    elif promoted_count or elite_count or execution_steps:
        _add(res, "elite_hands", "WARN", f"promoted={promoted_count} elite={elite_count} deterministic_ready={deterministic_ready} hands={hands_strength}/100 steps={execution_steps}; hands need stronger contracts", 12)
    elif request_count:
        _add(res, "elite_hands", "WARN", "no promoted/elite proof threads or execution steps; cortex output did not become hands output", 14)

    conv = int(convergence.get("converged_count") or 0) if isinstance(convergence, dict) else 0
    bounded = int(convergence.get("bounded_count") or 0) if isinstance(convergence, dict) else 0
    kept = int(precision_filter.get("kept_count") or 0) if isinstance(precision_filter, dict) else 0
    replay_ready = int(replay_core.get("deterministic_count") or 0) if isinstance(replay_core, dict) else 0
    if bounded:
        _add(res, "proof_convergence", "OK", f"converged={conv} bounded={bounded} ownership_kept={kept} replay_ready={replay_ready}", 12)
    elif elite_count:
        _add(res, "proof_convergence", "WARN", f"elite={elite_count} but bounded={bounded}; convergence still weak", 12)
    elif request_count:
        _add(res, "proof_convergence", "WARN", "no proof convergence output", 12)

    penalty = sum(c.weight for c in res.checks if c.status == "BLOCKER") + sum(max(1, c.weight // 2) for c in res.checks if c.status == "WARN")
    res.score = max(0, 100 - penalty)
    if res.blockers:
        res.verdict = "NOT_READY_FIX_BLOCKERS"
    elif res.score >= 85:
        res.verdict = "READY_FOR_NEXT_CAPTURE_OR_BOUNDARY_RUN"
    elif res.score >= 65:
        res.verdict = "PARTIAL_READY_NEEDS_HARDENING"
    else:
        res.verdict = "WEAK_RUN_REPAIR_REQUIRED"
    if res.blockers:
        res.next_actions.append("Fix blocker stages before trusting final reports.")
    if any("graphql" in w.lower() for w in res.warnings):
        res.next_actions.append("Improve GraphQL operation/risk/domain classification before next deep run.")
    if any("noise" in x.lower() for x in res.blockers + res.warnings):
        res.next_actions.append("Use adaptive filtered input for heavy stages and reduce static/telemetry pressure.")
    if any("universal_hunt_top3" in x.lower() for x in res.warnings):
        res.next_actions.append("Enable/repair universal hunt: micro-signals must feed exactly three bounded directions before broad hunting.")
    if any("boundary" in x.lower() for x in res.warnings):
        res.next_actions.append("Promote ownership candidates into multi-step state/capability safe-boundary ladders.")
    if any("proof_promotion" in x.lower() or "hands_strength" in x.lower() or "elite_hands" in x.lower() or "proof_convergence" in x.lower() for x in res.warnings):
        res.next_actions.append("Strengthen elite hands: promote top-3/state/capability threads into deterministic proof contracts and bounded execution steps.")
    if any("state_graph" in x.lower() or "capability_graph" in x.lower() for x in res.warnings):
        res.next_actions.append("Capture or model state transitions: auth → session → account → KYC → wallet → withdraw/deposit.")
    if not res.next_actions:
        res.next_actions.append("Run next capture with same paired flows plus one deeper high-value path.")
    _write(res, reports_dir)
    return res


def _write(res: PostCaptureQualityGate, reports_dir: Path) -> None:
    (reports_dir / "POST_CAPTURE_QUALITY_GATE.json").write_text(json.dumps(asdict(res), indent=2, ensure_ascii=False), encoding="utf-8")
    lines = ["# ALIS X — Post-Capture Quality Gate", "", f"- verdict: **{res.verdict}**", f"- score: **{res.score}/100**", "", "## Checks"]
    for c in res.checks:
        lines.append(f"- `{c.status}` `{c.name}` — {c.detail}")
    lines += ["", "## Blockers"] + ([f"- {x}" for x in res.blockers] or ["- none"])
    lines += ["", "## Warnings"] + ([f"- {x}" for x in res.warnings] or ["- none"])
    lines += ["", "## Next actions"] + [f"- {x}" for x in res.next_actions]
    (reports_dir / "POST_CAPTURE_QUALITY_GATE.md").write_text("\n".join(lines), encoding="utf-8")
