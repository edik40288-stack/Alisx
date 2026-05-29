from __future__ import annotations

"""Authoritative organism manifest.

This file is the single source of truth for a run after golden_pipeline has
started. It is intentionally deterministic: no AI calls, no network, no replay.
It links the canonical spine, executed stages, module registry, control brain,
memory, cortex, hands, proof and safety artifacts into one manifest so the
nervous-system auditor can prove ALIS is one organism rather than loose reports.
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


def _exists(reports_dir: Path, name: str) -> bool:
    return (reports_dir / name).exists()


@dataclass
class OrganismManifest:
    generated_at: float
    organism_version: str
    canonical_stage_order: list[str]
    executed_stages: list[str]
    missing_canonical_stages: list[str]
    singleton_owners: dict[str, Any]
    canonical_artifacts: dict[str, bool]
    data_flow: list[dict[str, Any]] = field(default_factory=list)
    health: dict[str, Any] = field(default_factory=dict)
    verdict: str = "UNKNOWN"


def run_organism_manifest(reports_dir: str | Path = "data/reports", proofs_dir: str | Path = "data/proofs") -> OrganismManifest:
    reports_dir = Path(reports_dir); proofs_dir = Path(proofs_dir)
    reports_dir.mkdir(parents=True, exist_ok=True); proofs_dir.mkdir(parents=True, exist_ok=True)
    golden = _read(reports_dir / "GOLDEN_PIPELINE.json", {})
    full = _read(reports_dir / "FULL_AUTO_SUMMARY.json", {})
    registry = _read(reports_dir / "MODULE_REGISTRY.json", {})
    control = _read(reports_dir / "CONTROL_BRAIN.json", {})
    quality = _read(reports_dir / "POST_CAPTURE_QUALITY_GATE.json", {})
    hands = _read(reports_dir / "HANDS_STRENGTH_AUDIT.json", {})
    convergence = _read(reports_dir / "PROOF_CONVERGENCE_ENGINE.json", {})
    precision = _read(reports_dir / "OWNERSHIP_PRECISION_FILTER.json", {})
    lineage = _read(reports_dir / "OWNERSHIP_LINEAGE_ENGINE.json", {})
    rescue = _read(reports_dir / "ADAPTIVE_REPLAY_RESCUE.json", {})
    paired = _read(reports_dir / "PAIRED_CAPTURE_GUARD.json", {})
    stability = _read(reports_dir / "ASYNC_BROWSER_STABILITY.json", {})

    canonical = golden.get("canonical_stage_order") or golden.get("stage_order") or []
    executed = golden.get("executed_stages") or golden.get("executed_stage_names") or []
    if not executed and isinstance(full, dict):
        executed = [str(s.get("name")) for s in full.get("stages", []) if isinstance(s, dict) and s.get("name")]
    missing = [s for s in canonical if s not in executed]
    artifacts = {
        "golden_pipeline": _exists(reports_dir, "GOLDEN_PIPELINE.json"),
        "paired_capture_guard": _exists(reports_dir, "PAIRED_CAPTURE_GUARD.json"),
        "report_freshness_guard": _exists(reports_dir, "REPORT_FRESHNESS_GUARD.json"),
        "control_brain": _exists(reports_dir, "CONTROL_BRAIN.json"),
        "semantic_cortex": _exists(reports_dir, "SEMANTIC_CORTEX.json") or _exists(reports_dir, "SEMANTIC_CORTEX_DIRECTIVES.json"),
        "unified_memory": _exists(reports_dir, "UNIFIED_MEMORY.json"),
        "state_graph": _exists(reports_dir, "STATE_GRAPH_ENGINE.json"),
        "capability_graph": _exists(reports_dir, "CAPABILITY_GRAPH.json"),
        "micro_signals": _exists(reports_dir, "MICRO_SIGNAL_HUNTER.json"),
        "top3_directions": _exists(reports_dir, "TOP3_DIRECTION_ENGINE.json"),
        "hypothesis_intuition": _exists(reports_dir, "HYPOTHESIS_INTUITION_ENGINE.json"),
        "adaptive_strategy": _exists(reports_dir, "ADAPTIVE_STRATEGY_ENGINE.json"),
        "offensive_curiosity": _exists(reports_dir, "OFFENSIVE_CURIOSITY_SCORER.json"),
        "proof_promotion": _exists(reports_dir, "PROOF_PROMOTION_ENGINE.json"),
        "proof_strengthener": _exists(reports_dir, "PROOF_THREAD_STRENGTHENER.json"),
        "proof_convergence": _exists(reports_dir, "PROOF_CONVERGENCE_ENGINE.json"),
        "execution_plan": _exists(reports_dir, "EXECUTION_PRIORITY_PLAN.json"),
        "ownership_lineage": _exists(reports_dir, "OWNERSHIP_LINEAGE_ENGINE.json"),
        "ownership_precision": _exists(reports_dir, "OWNERSHIP_PRECISION_FILTER.json"),
        "adaptive_replay_rescue": _exists(reports_dir, "ADAPTIVE_REPLAY_RESCUE.json"),
        "safe_boundary": _exists(reports_dir, "SAFE_CONFIRMATION_BOUNDARY.json"),
        "async_browser_stability": _exists(reports_dir, "ASYNC_BROWSER_STABILITY.json"),
        "quality_gate": _exists(reports_dir, "POST_CAPTURE_QUALITY_GATE.json"),
    }
    data_flow = [
        {"from": "capture", "to": "paired_capture_guard", "artifact": "PAIRED_CAPTURE_GUARD.json"},
        {"from": "capture", "to": "report_freshness_guard", "artifact": "REPORT_FRESHNESS_GUARD.json"},
        {"from": "capture", "to": "adaptive_noise_suppression", "artifact": "filtered_input"},
        {"from": "filtered_input", "to": "state_graph_engine", "artifact": "STATE_GRAPH_ENGINE.json"},
        {"from": "state_graph_engine", "to": "capability_graph", "artifact": "CAPABILITY_GRAPH.json"},
        {"from": "state/capability + semantic", "to": "micro/top3", "artifact": "MICRO_SIGNAL_HUNTER.json/TOP3_DIRECTION_ENGINE.json"},
        {"from": "micro/top3/state/capability + lineage/replay", "to": "hypothesis_intuition", "artifact": "HYPOTHESIS_INTUITION_ENGINE.json"},
        {"from": "intuition + replay blockers", "to": "adaptive_strategy", "artifact": "ADAPTIVE_STRATEGY_ENGINE.json"},
        {"from": "intuition + adaptive_strategy + paired capture", "to": "offensive_curiosity", "artifact": "OFFENSIVE_CURIOSITY_SCORER.json"},
        {"from": "micro/top3/intuition/adaptive/state/capability", "to": "proof_promotion", "artifact": "PROOF_PROMOTION_ENGINE.json"},
        {"from": "proof_promotion", "to": "proof_thread_strengthener", "artifact": "ELITE_PROOF_THREADS.json"},
        {"from": "elite_threads + ownership_lineage + ownership_precision + replay_rescue + deterministic_replay", "to": "proof_convergence", "artifact": "CONVERGED_PROOF_THREADS.json"},
        {"from": "converged_threads", "to": "execution_priority_planner/task_runner", "artifact": "BOUNDED_PROOF_THREADS.json"},
        {"from": "execution", "to": "safe_boundary/quality/memory", "artifact": "FINAL_OPERATOR_SUMMARY.json"},
    ]
    health = {
        "paired_capture_verdict": paired.get("verdict"),
        "paired_capture_score": paired.get("score"),
        "async_stability_verdict": stability.get("verdict"),
        "control_readiness": control.get("readiness"),
        "quality_verdict": quality.get("verdict"),
        "hands_strength_score": hands.get("hands_strength_score"),
        "converged_count": convergence.get("converged_count"),
        "bounded_count": convergence.get("bounded_count"),
        "ownership_precision_kept": precision.get("kept_count"),
        "ownership_precision_rejected": precision.get("rejected_count"),
        "ownership_lineage_strong": lineage.get("strong_count"),
        "replay_rescued_count": rescue.get("rescued_count"),
        "intuition_hypotheses": (_read(reports_dir / "HYPOTHESIS_INTUITION_ENGINE.json", {}) or {}).get("hypothesis_count"),
        "adaptive_strategies": (_read(reports_dir / "ADAPTIVE_STRATEGY_ENGINE.json", {}) or {}).get("strategy_count"),
    }
    critical_missing = [k for k, v in artifacts.items() if k in {"golden_pipeline","paired_capture_guard","control_brain","semantic_cortex","unified_memory","proof_convergence","execution_plan","quality_gate"} and not v]
    verdict = "ONE_ORGANISM_STRONG" if not critical_missing else "ORGANISM_NEEDS_REPAIR"
    manifest = OrganismManifest(time.time(), "2.0-final-hardening", list(canonical), list(executed), missing, registry.get("singleton_groups") or {}, artifacts, data_flow, health, verdict)
    payload = asdict(manifest)
    (reports_dir / "ORGANISM_MANIFEST.json").write_text(json.dumps(payload, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    lines = ["# ALIS X — Organism Manifest", "", f"- verdict: **{verdict}**", f"- executed stages: **{len(executed)}**", f"- missing canonical stages: **{len(missing)}**", "", "## Canonical artifacts"]
    for k, v in artifacts.items(): lines.append(f"- `{k}`: {'OK' if v else 'MISSING'}")
    lines += ["", "## Data flow"] + [f"- `{x['from']}` → `{x['to']}` → `{x['artifact']}`" for x in data_flow]
    (reports_dir / "ORGANISM_MANIFEST.md").write_text("\n".join(lines), encoding="utf-8")
    return manifest
