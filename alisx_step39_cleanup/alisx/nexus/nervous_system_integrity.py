from __future__ import annotations

"""Nervous System Integrity Auditor.

Checks that ALIS behaves as one organism: one golden spine, one control brain,
one semantic cortex, one memory loop, one task queue, one bounded hands path.
It is a diagnostic/quality gate only.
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
class IntegrityCheck:
    name: str
    status: str
    detail: str
    weight: int = 1


@dataclass
class NervousSystemIntegrityResult:
    generated_at: float
    verdict: str
    score: int
    checks: list[IntegrityCheck] = field(default_factory=list)
    blockers: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    next_best_actions: list[str] = field(default_factory=list)


def _add(res: NervousSystemIntegrityResult, name: str, status: str, detail: str, weight: int = 1) -> None:
    res.checks.append(IntegrityCheck(name, status, detail, weight))
    if status == "BLOCKER":
        res.blockers.append(f"{name}: {detail}")
    elif status == "WARN":
        res.warnings.append(f"{name}: {detail}")


def run_nervous_system_integrity(reports_dir: str | Path = "data/reports", proofs_dir: str | Path = "data/proofs") -> NervousSystemIntegrityResult:
    reports_dir = Path(reports_dir); proofs_dir = Path(proofs_dir)
    reports_dir.mkdir(parents=True, exist_ok=True); proofs_dir.mkdir(parents=True, exist_ok=True)
    res = NervousSystemIntegrityResult(time.time(), "UNKNOWN", 100)

    manifest = _read(reports_dir / "GOLDEN_PIPELINE.json", {})
    organism_manifest = _read(reports_dir / "ORGANISM_MANIFEST.json", {})
    registry = _read(reports_dir / "MODULE_REGISTRY.json", {})
    control = _read(reports_dir / "CONTROL_BRAIN.json", {})
    cortex = _read(reports_dir / "SEMANTIC_CORTEX.json", {})
    memory = _read(reports_dir / "UNIFIED_MEMORY.json", {})
    architect = _read(reports_dir / "ORGANISM_ARCHITECT.json", {})
    tasks = _read(reports_dir / "ORGANISM_TASK_QUEUE.json", {})
    elite = _read(reports_dir / "ELITE_PROOF_THREADS.json", [])
    hands = _read(reports_dir / "HANDS_STRENGTH_AUDIT.json", {})
    exec_plan = _read(reports_dir / "EXECUTION_PRIORITY_PLAN.json", {})
    convergence = _read(reports_dir / "PROOF_CONVERGENCE_ENGINE.json", {})
    precision = _read(reports_dir / "OWNERSHIP_PRECISION_FILTER.json", {})
    replay_core = _read(reports_dir / "DETERMINISTIC_REPLAY_CORE.json", {})
    quality = _read(reports_dir / "POST_CAPTURE_QUALITY_GATE.json", {})

    stages = (organism_manifest.get("executed_stages") or manifest.get("executed_stages") or manifest.get("executed_stage_names") or manifest.get("stage_order") or manifest.get("canonical_stage_order") or [])
    if ("golden_pipeline" in json.dumps(manifest).lower() or organism_manifest) and stages:
        _add(res, "golden_spine", "OK", f"stages={len(stages)} manifest={bool(organism_manifest)}", 10)
    else:
        _add(res, "golden_spine", "BLOCKER", "missing golden pipeline manifest/stages", 25)

    singleton_groups = registry.get("singleton_groups") or {}
    if isinstance(singleton_groups, dict):
        bad = {k: v for k, v in singleton_groups.items() if isinstance(v, list) and k in {"golden_pipeline", "control_brain", "semantic_cortex", "coverage_memory", "bounded_task_executor"} and len(v) != 1}
        if bad:
            _add(res, "singleton_control", "BLOCKER", f"bad singleton groups={bad}", 20)
        else:
            _add(res, "singleton_control", "OK", "one owner for golden/control/cortex/memory/task runner", 10)
    else:
        _add(res, "singleton_control", "WARN", "module registry missing singleton groups", 8)

    decisions = control.get("decisions") or []
    if decisions:
        _add(res, "control_brain", "OK", f"decisions={len(decisions)} readiness={control.get('readiness')}", 8)
    else:
        _add(res, "control_brain", "WARN", "no control decisions recorded", 8)

    if cortex or (reports_dir / "SEMANTIC_CORTEX_DIRECTIVES.json").exists():
        _add(res, "semantic_cortex", "OK", "semantic cortex artifacts present", 7)
    else:
        _add(res, "semantic_cortex", "WARN", "semantic cortex missing", 8)

    if isinstance(memory, dict) and (memory.get("coverage") is not None or memory.get("endpoint_count") is not None):
        _add(res, "unified_memory", "OK", f"checked={memory.get('checked_count', 0)} endpoints={memory.get('endpoint_count', 0)}", 7)
    else:
        _add(res, "unified_memory", "WARN", "unified memory missing or empty", 8)

    task_count = int(architect.get("task_count") or len(tasks.get("tasks") or [])) if isinstance(tasks, dict) else int(architect.get("task_count") or 0)
    if task_count:
        _add(res, "organism_task_queue", "OK", f"tasks={task_count}", 8)
    else:
        _add(res, "organism_task_queue", "WARN", "no unified bounded task queue", 10)

    elite_count = len(elite) if isinstance(elite, list) else 0
    hand_score = int(hands.get("hands_strength_score") or exec_plan.get("hands_strength_score") or 0) if isinstance(hands, dict) else 0
    if elite_count and hand_score >= 80:
        _add(res, "hands_strength", "OK", f"elite_threads={elite_count} hands_strength={hand_score}/100", 12)
    elif elite_count:
        _add(res, "hands_strength", "WARN", f"elite_threads={elite_count} but hands_strength={hand_score}/100", 10)
    else:
        _add(res, "hands_strength", "WARN", "no elite proof threads; hands are not carrying cortex output yet", 12)

    conv_count = int(convergence.get("converged_count") or 0) if isinstance(convergence, dict) else 0
    bounded_count = int(convergence.get("bounded_count") or 0) if isinstance(convergence, dict) else 0
    kept_ownership = int(precision.get("kept_count") or 0) if isinstance(precision, dict) else 0
    replay_det = int(replay_core.get("deterministic_count") or 0) if isinstance(replay_core, dict) else 0
    if conv_count and bounded_count:
        _add(res, "proof_convergence", "OK", f"converged={conv_count} bounded={bounded_count} ownership_kept={kept_ownership} replay_ready={replay_det}", 12)
    elif elite_count:
        _add(res, "proof_convergence", "WARN", f"elite_threads={elite_count} but converged={conv_count} bounded={bounded_count}", 12)
    else:
        _add(res, "proof_convergence", "WARN", "no converged bounded proof threads", 12)

    if isinstance(quality, dict) and quality.get("blockers"):
        _add(res, "post_quality", "BLOCKER", f"quality blockers={quality.get('blockers')[:5]}", 15)
    elif isinstance(quality, dict) and quality.get("verdict"):
        _add(res, "post_quality", "OK", f"verdict={quality.get('verdict')} score={quality.get('score')}", 7)
    else:
        _add(res, "post_quality", "WARN", "post-capture quality gate not available yet", 4)

    penalty = sum(c.weight for c in res.checks if c.status == "BLOCKER") + sum(max(1, c.weight // 2) for c in res.checks if c.status == "WARN")
    res.score = max(0, 100 - penalty)
    if res.blockers:
        res.verdict = "NERVOUS_SYSTEM_BROKEN"
    elif res.score >= 88:
        res.verdict = "ONE_LIVING_SYSTEM_STRONG"
    elif res.score >= 72:
        res.verdict = "ONE_LIVING_SYSTEM_NEEDS_TUNING"
    else:
        res.verdict = "ORGANISM_FRAGMENTED"

    if any("hands" in x.lower() for x in res.warnings + res.blockers):
        res.next_best_actions.append("Strengthen proof threads until elite hands plan carries semantic/state/capability reasoning.")
    if any("task" in x.lower() for x in res.warnings + res.blockers):
        res.next_best_actions.append("Feed elite proof threads into ORGANISM_TASK_QUEUE before broad hunters.")
    if any("quality" in x.lower() for x in res.blockers):
        res.next_best_actions.append("Fix post-capture blockers before trusting final output.")
    if not res.next_best_actions:
        res.next_best_actions.append("Run next paired capture and compare elite proof/hands metrics across runs.")

    payload = asdict(res)
    (reports_dir / "NERVOUS_SYSTEM_INTEGRITY.json").write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    lines = ["# ALIS X — Nervous System Integrity", "", f"- verdict: **{res.verdict}**", f"- score: **{res.score}/100**", "", "## Checks"]
    for c in res.checks:
        lines.append(f"- `{c.status}` `{c.name}` — {c.detail}")
    lines += ["", "## Blockers"] + ([f"- {x}" for x in res.blockers] or ["- none"])
    lines += ["", "## Warnings"] + ([f"- {x}" for x in res.warnings] or ["- none"])
    lines += ["", "## Next actions"] + [f"- {x}" for x in res.next_best_actions]
    text = "\n".join(lines)
    (reports_dir / "NERVOUS_SYSTEM_INTEGRITY.md").write_text(text, encoding="utf-8")
    (proofs_dir / "NERVOUS_SYSTEM_INTEGRITY.md").write_text(text, encoding="utf-8")
    return res
