from __future__ import annotations

"""Central action permission gate for ALIS X.

This is not another brain. It is the enforcement point for the existing brain,
manifest, memory, paired-capture guard and proof-convergence outputs.
Heavy organs must not decide alone whether to keep hunting; they receive a
bounded contract here and report back to the same memory loop.
"""

import json
import os
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

TRUTHY = {"1", "true", "yes", "on"}


def _read_json(path: Path, default: Any = None) -> Any:
    try:
        if path.exists():
            return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return default
    return default


def _truthy(name: str, default: bool = True) -> bool:
    return os.getenv(name, "true" if default else "false").strip().lower() in TRUTHY


@dataclass
class ActionPermission:
    stage: str
    permission: str
    reason: str
    max_targets: int = 0
    max_elapsed_sec: int = 0
    required_inputs: list[str] = field(default_factory=list)
    consults: list[str] = field(default_factory=list)
    skip_if_reports_exist: list[str] = field(default_factory=list)
    stop_conditions: list[str] = field(default_factory=list)


@dataclass
class OrganismActionGateResult:
    generated_at: float
    verdict: str
    mode: str
    score: int
    blockers: list[str]
    warnings: list[str]
    permissions: list[ActionPermission]
    next_actions: list[str]
    source_signals: dict[str, Any]


def _roles_from_audit(audit: dict[str, Any]) -> dict[str, int]:
    roles = audit.get("roles") if isinstance(audit, dict) else {}
    return roles if isinstance(roles, dict) else {}


def _roles_from_paired_guard(paired: dict[str, Any]) -> dict[str, int]:
    roles = paired.get("roles") if isinstance(paired, dict) else {}
    if not isinstance(roles, dict):
        return {}
    out: dict[str, int] = {}
    for k in ("attacker", "victim"):
        try:
            out[k] = int(roles.get(k) or 0)
        except Exception:
            out[k] = 0
    return out


def _roles_from_capture_summary(input_dir: Path) -> dict[str, int]:
    try:
        data = json.loads((input_dir / "_capture_summary.json").read_text(encoding="utf-8"))
    except Exception:
        return {}
    out: dict[str, int] = {}
    for k in ("attacker", "victim"):
        try:
            out[k] = int(data.get(k) or data.get(f"{k}_count") or 0)
        except Exception:
            out[k] = 0
    return out


def _merge_roles(*items: dict[str, int]) -> dict[str, int]:
    out = {"attacker": 0, "victim": 0}
    for roles in items:
        if not isinstance(roles, dict):
            continue
        for k in ("attacker", "victim"):
            try:
                out[k] = max(out.get(k, 0), int(roles.get(k) or 0))
            except Exception:
                pass
    return {k: v for k, v in out.items() if v}


def _paired_score(paired: dict[str, Any], audit: dict[str, Any]) -> int:
    if isinstance(paired, dict):
        score = paired.get("score") or paired.get("paired_score")
        try:
            return int(score)
        except Exception:
            pass
    count = int(audit.get("paired_endpoint_count") or 0) if isinstance(audit, dict) else 0
    return min(100, count * 12)


def _has_meaningful_proofs(reports_dir: Path) -> bool:
    conv = _read_json(reports_dir / "PROOF_CONVERGENCE_ENGINE.json", {})
    if isinstance(conv, dict) and int(conv.get("bounded_count") or 0) > 0:
        return True
    for name in ("BOUNDED_PROOF_THREADS.json", "CONVERGED_PROOF_THREADS.json"):
        data = _read_json(reports_dir / name, [])
        if isinstance(data, list) and data:
            return True
    return False


def build_action_gate(reports_dir: str | Path = "data/reports", input_dir: str | Path = "data/input") -> OrganismActionGateResult:
    reports_dir = Path(reports_dir)
    audit = _read_json(reports_dir / "PIPELINE_AUDIT.json", {}) or {}
    brain = _read_json(reports_dir / "CONTROL_BRAIN.json", {}) or {}
    memory = _read_json(reports_dir / "UNIFIED_MEMORY.json", {}) or {}
    paired = _read_json(reports_dir / "PAIRED_CAPTURE_GUARD.json", {}) or {}
    top3 = _read_json(reports_dir / "TOP3_DIRECTION_ENGINE.json", {}) or {}
    micro = _read_json(reports_dir / "MICRO_SIGNAL_HUNTER.json", {}) or {}
    intuition = _read_json(reports_dir / "HYPOTHESIS_INTUITION_ENGINE.json", {}) or {}
    strategy = _read_json(reports_dir / "ADAPTIVE_STRATEGY_ENGINE.json", {}) or {}
    curiosity = _read_json(reports_dir / "OFFENSIVE_CURIOSITY_SCORER.json", {}) or {}
    replay_core = _read_json(reports_dir / "DETERMINISTIC_REPLAY_CORE.json", {}) or {}
    convergence = _read_json(reports_dir / "PROOF_CONVERGENCE_ENGINE.json", {}) or {}
    guarded = _read_json(reports_dir / "EXECUTION_RESULTS.json", {}) or {}
    replay_harness = _read_json(reports_dir / "REPLAY_HARNESS.json", {}) or {}
    freshness = _read_json(reports_dir / "REPORT_FRESHNESS_GUARD.json", {}) or {}

    blockers: list[str] = []
    warnings: list[str] = []
    audit_roles = _roles_from_audit(audit)
    paired_roles = _roles_from_paired_guard(paired)
    summary_roles = _roles_from_capture_summary(Path(input_dir))
    roles = _merge_roles(audit_roles, paired_roles, summary_roles)
    paired_score = _paired_score(paired, audit)
    paired_verdict = str(paired.get("verdict") or "") if isinstance(paired, dict) else ""
    paired_blockers = paired.get("blockers") or [] if isinstance(paired, dict) else []
    try:
        paired_routes = int(paired.get("route_pairs") or paired.get("paired_routes") or 0) if isinstance(paired, dict) else 0
    except Exception:
        paired_routes = 0
    request_count = int(audit.get("request_count") or memory.get("request_count") or sum(roles.values()) or 0)
    top3_count = int(top3.get("selected_count") or len(top3.get("directions") or [])) if isinstance(top3, dict) else 0
    micro_count = int(micro.get("total_signals") or micro.get("direction_seed_count") or len(micro.get("top_signals") or [])) if isinstance(micro, dict) else 0
    intuition_count = int(intuition.get("hypothesis_count") or len(intuition.get("top_hypotheses") or [])) if isinstance(intuition, dict) else 0
    strategy_count = int(strategy.get("strategy_count") or len(strategy.get("strategies") or [])) if isinstance(strategy, dict) else 0
    curiosity_count = int(curiosity.get("target_count") or len(curiosity.get("targets") or [])) if isinstance(curiosity, dict) else 0
    bounded_count = int(convergence.get("bounded_count") or 0) if isinstance(convergence, dict) else 0
    replay_ready = int(replay_core.get("deterministic_count") or 0) if isinstance(replay_core, dict) else 0
    duplicate_rows = int(audit.get("duplicate_signals", {}).get("report_row_duplicates") or memory.get("duplicate_rows") or 0) if isinstance(audit, dict) else 0

    # Human-paced mode is the default after the replay/executor issues found in
    # step43.  Hypothesis expansion may continue, but execution pressure is
    # capped to small, human-like batches unless explicitly overridden.
    human_pace = _truthy("ALISX_HUMAN_PACE", True)
    pressure_mode = (_truthy("ALISX_PRESSURE_HUNT", False) or _truthy("ALISX_HARD_BOUNDARY_ONLY", False)) and not human_pace
    guarded_executed = int(guarded.get("executed_count") or 0) if isinstance(guarded, dict) else 0
    guarded_blocked = int(guarded.get("blocked_count") or 0) if isinstance(guarded, dict) else 0
    replay_case_count = int(replay_harness.get("case_count") or 0) if isinstance(replay_harness, dict) else 0
    replay_stable = int(replay_harness.get("stable_count") or 0) if isinstance(replay_harness, dict) else 0
    executor_or_replay_blocked = (guarded_blocked > 0 and guarded_executed == 0) or (replay_case_count > 0 and replay_stable == 0)
    dual_role_ready = bool(roles.get("attacker") and roles.get("victim"))
    paired_ready = paired_verdict == "PAIRING_READY" or (dual_role_ready and (paired_routes >= 3 or paired_score >= int(os.getenv("ALISX_MIN_PAIR_SCORE", "45"))))
    if request_count == 0:
        blockers.append("NO_CAPTURE")
    if not dual_role_ready:
        blockers.append(f"DUAL_ROLE_MISSING:{roles}")
    min_pair_score = int(os.getenv("ALISX_MIN_PAIR_SCORE", "45"))
    if not paired_ready and paired_score < min_pair_score:
        # In pressure mode, weak pairing is a warning as long as both roles exist;
        # it must not downgrade the whole organism to observe_only.
        if pressure_mode and dual_role_ready:
            warnings.append(f"LOW_PAIR_SCORE_PRESSURE_CONTINUES:{paired_score}")
        else:
            blockers.append(f"LOW_PAIR_SCORE:{paired_score}")
    if paired_blockers and pressure_mode and dual_role_ready:
        warnings.append(f"PAIRED_GUARD_WARNINGS_CONTINUE:{paired_blockers[:3]}")
    if duplicate_rows > int(os.getenv("ALISX_DUPLICATE_WARN_THRESHOLD", "1200")):
        warnings.append(f"REPORT_DUPLICATE_PRESSURE:{duplicate_rows}")
    if freshness.get("stale_count", 0) or freshness.get("quarantined_count", 0):
        warnings.append("STALE_REPORTS_QUARANTINED")
    if executor_or_replay_blocked:
        warnings.append("EXECUTION_REPLAY_PRESSURE_REDUCED_TO_HUMAN_BATCH")

    mode = "bounded"
    if blockers:
        mode = "observe_only"
    elif executor_or_replay_blocked and human_pace:
        mode = "controlled_human_execution"
    elif pressure_mode and (bounded_count > 0 or strategy_count > 0 or intuition_count > 0 or top3_count > 0 or micro_count > 0):
        mode = "pressure_execution"
    elif bounded_count > 0:
        mode = "proof_first"
    elif strategy_count > 0 or intuition_count > 0:
        mode = "adaptive_intuition"
    elif top3_count > 0 or micro_count > 0:
        mode = "directed_hunt"

    # Budgets are contracts, not arbitrary brakes. Heavy stages must show new value
    # within these bounds or hand control back to proof/convergence layers.
    careful = human_pace and not pressure_mode
    human_batch = max(1, int(os.getenv("ALISX_HUMAN_EXECUTION_BATCH", "3")))
    base_top = int(os.getenv("ALISX_CONTROLLED_HUNTER_TOP", str(human_batch if mode == "controlled_human_execution" else ("90" if pressure_mode else ("12" if careful else "60")))))
    if mode == "controlled_human_execution":
        wide_top = precision_top = human_batch
    elif mode == "proof_first":
        wide_top = min(base_top, 18)
        precision_top = min(base_top + 10, 28)
    elif mode == "pressure_execution":
        wide_top = min(base_top + max(10, strategy_count + top3_count + micro_count // 20), 90)
        precision_top = min(base_top + 30 + max(8, intuition_count), 120)
    elif mode == "adaptive_intuition":
        wide_top = min(base_top + max(6, strategy_count), 54)
        precision_top = min(base_top + 18 + max(4, intuition_count // 2), 72)
    elif mode == "directed_hunt":
        wide_top = base_top
        precision_top = base_top + 12
    else:
        wide_top = 0
        precision_top = 0

    max_wide_sec = int(os.getenv("ALISX_WIDE_HUNTER_MAX_SEC", "240" if pressure_mode else ("360" if careful else "240")))
    max_precision_sec = int(os.getenv("ALISX_PRECISION_HUNTER_MAX_SEC", "300" if pressure_mode else ("420" if careful else "300")))
    if blockers:
        max_wide_sec = max_precision_sec = 0

    permissions = [
        ActionPermission(
            stage="active_verify",
            permission="ALLOW" if not blockers else "SKIP",
            reason="cheap bounded verifier may run only after paired capture is acceptable" if not blockers else "paired capture/action gate blockers",
            max_targets=min(40, base_top),
            max_elapsed_sec=180 if not blockers else 0,
            required_inputs=["paired_capture_guard", "control_brain", "unified_memory"],
            consults=["CONTROL_BRAIN.json", "UNIFIED_MEMORY.json", "PAIRED_CAPTURE_GUARD.json"],
            stop_conditions=["no new protected/suspect signals", "role gap", "browser closed"],
        ),
        ActionPermission(
            stage="wide_hunter",
            permission="ALLOW" if wide_top else "SKIP",
            reason=("proof-first bounded wide pass" if mode == "proof_first" else "directed top-3/micro-signal wide pass") if wide_top else "no paired/action permission for broad hunting",
            max_targets=wide_top,
            max_elapsed_sec=max_wide_sec,
            required_inputs=["top3_directions", "micro_signals", "intuition_hypotheses", "adaptive_strategy", "paired_capture_guard", "unified_memory"],
            consults=["TOP3_DIRECTION_ENGINE.json", "MICRO_SIGNAL_HUNTER.json", "HYPOTHESIS_INTUITION_ENGINE.json", "ADAPTIVE_STRATEGY_ENGINE.json", "UNIFIED_MEMORY.json", "PAIRED_CAPTURE_GUARD.json"],
            skip_if_reports_exist=["BOUNDED_PROOF_THREADS.json"] if mode == "proof_first" else [],
            stop_conditions=["max_elapsed", "max_targets", "no_new_signal_window", "browser_closed", "proof_converged"],
        ),
        ActionPermission(
            stage="precision_hunter",
            permission="ALLOW" if precision_top else "SKIP",
            reason="precision pass must be bounded by control-brain/action-gate budget",
            max_targets=precision_top,
            max_elapsed_sec=max_precision_sec,
            required_inputs=["paired_capture_guard", "unified_memory", "deterministic_replay_core", "adaptive_strategy"],
            consults=["UNIFIED_MEMORY.json", "DETERMINISTIC_REPLAY_CORE.json", "ADAPTIVE_STRATEGY_ENGINE.json", "PROOF_CONVERGENCE_ENGINE.json"],
            stop_conditions=["max_elapsed", "max_targets", "replay_unstable", "proof_converged"],
        ),
        ActionPermission(
            stage="task_runner",
            permission="ALLOW" if not blockers else "GUIDED_ONLY",
            reason="execute only promoted bounded tasks through organism queue" if not blockers else "paired capture blockers; no autonomous execution",
            max_targets=(human_batch if mode == "controlled_human_execution" else (160 if pressure_mode else 12)) if not blockers else 0,
            max_elapsed_sec=(120 if mode == "controlled_human_execution" else (540 if pressure_mode else 180)) if not blockers else 0,
            required_inputs=["ORGANISM_TASK_QUEUE.json", "EXECUTION_PRIORITY_PLAN.json"],
            consults=["PROOF_CONVERGENCE_ENGINE.json", "EXECUTION_PRIORITY_PLAN.json", "SAFE_CONFIRMATION_BOUNDARY.json"],
            stop_conditions=["unsafe boundary", "unpaired ownership", "browser closed"],
        ),
        ActionPermission(
            stage="unified_executor",
            permission="ALLOW" if not blockers else "GUIDED_ONLY",
            reason="human-paced execution: expand hypotheses but execute only a tiny reviewed batch" if mode == "controlled_human_execution" else "canonical executor consumes only gate-approved tasks",
            max_targets=(human_batch if human_pace else (80 if pressure_mode else 12)) if not blockers else 0,
            max_elapsed_sec=(120 if human_pace else 360) if not blockers else 0,
            required_inputs=["HYPOTHESIS_POOL_ACTIVE_TASKS.json", "BRAIN_TO_HANDS_ROUTER.json"],
            consults=["EXECUTION_RESULTS.json", "REPLAY_HARNESS.json", "ORGANISM_ACTION_GATE.json"],
            stop_conditions=["after_each_action_analyze_result", "max_targets", "missing_session", "replay_unstable"],
        ),
    ]

    score = 100 - 28 * len(blockers) - 6 * len(warnings)
    score = max(0, min(100, score))
    verdict = "ALLOW_BOUNDED_ORGANISM_RUN" if not blockers else "OBSERVE_ONLY_FIX_CAPTURE"
    next_actions = []
    if blockers:
        next_actions.append("Capture the same high-value flows in both attacker and victim before running heavy hunters.")
    if bounded_count:
        next_actions.append("Prefer proof convergence/execution plan over broad hunting; do not repeat already converged routes.")
    if warnings:
        next_actions.append("Reduce report/route duplicate pressure before expanding search.")

    return OrganismActionGateResult(
        generated_at=time.time(),
        verdict=verdict,
        mode=mode,
        score=score,
        blockers=blockers,
        warnings=warnings,
        permissions=permissions,
        next_actions=next_actions,
        source_signals={
            "roles": roles,
            "paired_score": paired_score,
            "paired_verdict": paired_verdict,
            "paired_routes": paired_routes,
            "request_count": request_count,
            "top3_directions": top3_count,
            "micro_signals": micro_count,
            "intuition_hypotheses": intuition_count,
            "adaptive_strategies": strategy_count,
            "curiosity_targets": curiosity_count,
            "bounded_proof_threads": bounded_count,
            "deterministic_replay_ready": replay_ready,
            "duplicate_rows": duplicate_rows,
            "guarded_executed": guarded_executed,
            "guarded_blocked": guarded_blocked,
            "replay_case_count": replay_case_count,
            "replay_stable": replay_stable,
            "human_pace": human_pace,
        },
    )


def run_organism_action_gate(reports_dir: str | Path = "data/reports", input_dir: str | Path = "data/input") -> dict[str, Any]:
    reports_dir = Path(reports_dir)
    reports_dir.mkdir(parents=True, exist_ok=True)
    res = build_action_gate(reports_dir=reports_dir, input_dir=input_dir)
    data = asdict(res)
    (reports_dir / "ORGANISM_ACTION_GATE.json").write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    lines = [
        "# ALIS X — Organism Action Gate",
        "",
        "Central permission contract. Heavy organs do not run as independent bots.",
        "",
        f"- verdict: **{res.verdict}**",
        f"- mode: **{res.mode}**",
        f"- score: **{res.score}/100**",
        "",
        "## Permissions",
    ]
    for p in res.permissions:
        lines += [
            f"### `{p.stage}`",
            f"- permission: **{p.permission}**",
            f"- max_targets: **{p.max_targets}**",
            f"- max_elapsed_sec: **{p.max_elapsed_sec}**",
            f"- reason: {p.reason}",
            f"- consults: `{', '.join(p.consults)}`",
            f"- stop_conditions: `{', '.join(p.stop_conditions)}`",
            "",
        ]
    lines += ["## Blockers"] + ([f"- `{b}`" for b in res.blockers] or ["- none"])
    lines += ["", "## Warnings"] + ([f"- `{w}`" for w in res.warnings] or ["- none"])
    lines += ["", "## Source signals", "```json", json.dumps(res.source_signals, indent=2, ensure_ascii=False), "```"]
    (reports_dir / "ORGANISM_ACTION_GATE.md").write_text("\n".join(lines), encoding="utf-8")
    return data


def permission_for(stage: str, reports_dir: str | Path = "data/reports") -> dict[str, Any]:
    data = _read_json(Path(reports_dir) / "ORGANISM_ACTION_GATE.json", {}) or {}
    for p in data.get("permissions") or []:
        if isinstance(p, dict) and p.get("stage") == stage:
            return p
    return {"stage": stage, "permission": "ALLOW", "max_targets": 0, "max_elapsed_sec": 0, "reason": "no gate report; compatibility allow"}
