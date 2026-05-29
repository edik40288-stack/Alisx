from __future__ import annotations

import json
import os
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from alisx.nexus.module_registry import write_module_registry_report, expected_reports
from alisx.nexus.unified_memory import run_unified_memory


def _read_json(path: Path, default: Any) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return default


def _write_json(path: Path, data: Any) -> None:
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False, default=str), encoding="utf-8")


@dataclass
class BrainDecision:
    stage: str
    action: str
    reason: str
    priority: int = 50
    inputs: list[str] = field(default_factory=list)


@dataclass
class ControlBrainResult:
    generated_at: float
    run_phase: str
    readiness: str
    organism_score: int
    blockers: list[str] = field(default_factory=list)
    decisions: list[BrainDecision] = field(default_factory=list)
    duplicate_modules: dict[str, Any] = field(default_factory=dict)
    missing_reports: list[str] = field(default_factory=list)
    memory: dict[str, Any] = field(default_factory=dict)


class ControlBrain:
    """ALIS central decision layer.

    Existing modules still do their specialized jobs. This brain unifies their state,
    prevents blind repetition and writes the one authoritative next-action verdict.
    """

    def __init__(self, input_dir: str | Path = "data/input", reports_dir: str | Path = "data/reports", proofs_dir: str | Path = "data/proofs") -> None:
        self.input_dir = Path(input_dir)
        self.reports_dir = Path(reports_dir)
        self.proofs_dir = Path(proofs_dir)
        self.reports_dir.mkdir(parents=True, exist_ok=True)
        self.proofs_dir.mkdir(parents=True, exist_ok=True)

    def run(self, phase: str = "post") -> ControlBrainResult:
        registry = write_module_registry_report(self.reports_dir, project_root=self._project_root())
        memory_result = run_unified_memory(self.input_dir, self.reports_dir)
        audit = _read_json(self.reports_dir / "PIPELINE_AUDIT.json", {})
        living = _read_json(self.reports_dir / "LIVING_CONTEXT.json", {})
        full = _read_json(self.reports_dir / "FULL_AUTO_SUMMARY.json", {})
        cortex = _read_json(self.reports_dir / "SEMANTIC_CORTEX.json", {})
        cortex_map = cortex.get("semantic_map", {}) if isinstance(cortex, dict) else {}
        quality_gate = _read_json(self.reports_dir / "POST_CAPTURE_QUALITY_GATE.json", {})
        boundary_ladders = _read_json(self.reports_dir / "BOUNDARY_LADDER.json", [])
        micro_signals = _read_json(self.reports_dir / "MICRO_SIGNAL_HUNTER.json", {})
        top3_directions = _read_json(self.reports_dir / "TOP3_DIRECTION_ENGINE.json", {})
        intuition = _read_json(self.reports_dir / "HYPOTHESIS_INTUITION_ENGINE.json", {})
        adaptive_strategy = _read_json(self.reports_dir / "ADAPTIVE_STRATEGY_ENGINE.json", {})
        curiosity = _read_json(self.reports_dir / "OFFENSIVE_CURIOSITY_SCORER.json", {})
        proof_promotion = _read_json(self.reports_dir / "PROOF_PROMOTION_ENGINE.json", {})
        proof_strengthener = _read_json(self.reports_dir / "PROOF_THREAD_STRENGTHENER.json", {})
        hands_audit = _read_json(self.reports_dir / "HANDS_STRENGTH_AUDIT.json", {})
        elite_threads = _read_json(self.reports_dir / "ELITE_PROOF_THREADS.json", [])
        execution_priority = _read_json(self.reports_dir / "EXECUTION_PRIORITY_PLAN.json", {})
        hypothesis_pool = _read_json(self.reports_dir / "HYPOTHESIS_POOL.json", {})
        state_graph = _read_json(self.reports_dir / "STATE_GRAPH_ENGINE.json", {})
        capability_graph = _read_json(self.reports_dir / "CAPABILITY_GRAPH.json", {})
        blockers: list[str] = []
        blockers.extend([str(x) for x in audit.get("blockers", []) if x])
        blockers.extend([str(x) for x in living.get("bottlenecks", []) if x])
        blockers = list(dict.fromkeys(blockers))[:40]

        expected = expected_reports()
        missing = [name for name in expected if not (self.reports_dir / name).exists() and not (self.proofs_dir / name).exists()]
        missing = missing[:80]

        decisions: list[BrainDecision] = []
        mem = asdict(memory_result)
        contradictions = list(cortex_map.get("contradictions") or []) if isinstance(cortex_map, dict) else []
        next_actions = list(cortex_map.get("next_best_actions") or []) if isinstance(cortex_map, dict) else []
        for c in contradictions[:20]:
            if isinstance(c, dict):
                blockers.append(f"SEMANTIC_{c.get('type', 'gap')}: {c.get('detail', '')}")
        if next_actions:
            decisions.append(BrainDecision("semantic", "follow_semantic_next_best_actions", "Semantic cortex ranked bounded next-best actions from observed memory.", 91, ["SEMANTIC_CORTEX.json", "SEMANTIC_CORTEX_DIRECTIVES.json"]))
        pool_total = int(hypothesis_pool.get("total_items") or 0) if isinstance(hypothesis_pool, dict) else 0
        pool_exec = int(hypothesis_pool.get("executable_candidates") or 0) if isinstance(hypothesis_pool, dict) else 0
        if pool_total:
            decisions.append(BrainDecision("hypothesis_pool", "approve_from_unified_hypothesis_pool", "All specialist theories have been normalized into one pool; execution must come only through brain-approved queue.", 100, ["HYPOTHESIS_POOL.json", "BRAIN_TO_HANDS_ROUTER.json", "BRAIN_APPROVED_HANDS_QUEUE.json"]))
        elif phase in {"plan", "post"} and getattr(memory_result, "request_count", 0):
            decisions.append(BrainDecision("hypothesis_pool", "build_unified_hypothesis_pool", "Captured data exists but no unified hypothesis pool was found; do not execute side-channel tasks.", 100, ["SEMANTIC_CORTEX.json", "ACTIVE_HANDS.json", "EXECUTION_PRIORITY_PLAN.json"]))
        micro_count = int(micro_signals.get("total_signals") or len(micro_signals.get("top_signals") or [])) if isinstance(micro_signals, dict) else 0
        direction_count = int(top3_directions.get("selected_count") or len(top3_directions.get("directions") or [])) if isinstance(top3_directions, dict) else 0
        if micro_count:
            decisions.append(BrainDecision("universal_hunt", "collect_and_preserve_micro_signals", "Universal hunt found tiny signals; do not end the run when obvious bugs are absent.", 97, ["MICRO_SIGNAL_HUNTER.json"]))
        if direction_count:
            decisions.append(BrainDecision("direction", "walk_top3_directions", "Top-3 direction engine compressed universal hunt into three bounded paths for small-step escalation.", 98, ["TOP3_DIRECTION_ENGINE.json", "BOUNDARY_LADDER.json"]))
        elif memory_result.request_count:
            decisions.append(BrainDecision("direction", "build_top3_directions", "Captured data exists but no top-3 directions were selected; repair universal hunt before broad verification.", 96, ["MICRO_SIGNAL_HUNTER.json", "STATE_GRAPH_ENGINE.json", "CAPABILITY_GRAPH.json"]))
        intuition_count = int(intuition.get("hypothesis_count") or len(intuition.get("top_hypotheses") or [])) if isinstance(intuition, dict) else 0
        strategy_count = int(adaptive_strategy.get("strategy_count") or len(adaptive_strategy.get("strategies") or [])) if isinstance(adaptive_strategy, dict) else 0
        curiosity_count = int(curiosity.get("target_count") or len(curiosity.get("targets") or [])) if isinstance(curiosity, dict) else 0
        if intuition_count:
            decisions.append(BrainDecision("intuition", "walk_data_grounded_non_obvious_hypotheses", "Intuition engine created multi-anchor hypotheses; pursue these before repeating endpoint hunting.", 99, ["HYPOTHESIS_INTUITION_ENGINE.json", "ADAPTIVE_STRATEGY_ENGINE.json"]))
        if strategy_count:
            decisions.append(BrainDecision("adaptive_strategy", "pivot_when_primary_path_stalls", "Adaptive strategy engine defined route/state/capability pivots so failed replay does not become a dead end.", 99, ["ADAPTIVE_STRATEGY_ENGINE.json", "ORGANISM_ACTION_GATE.json"]))
        if curiosity_count:
            decisions.append(BrainDecision("curiosity", "ask_highest_value_safe_question", "Offensive curiosity scorer ranked data-backed asymmetric questions for the next bounded step.", 94, ["OFFENSIVE_CURIOSITY_SCORER.json"]))
        promoted_count = int(proof_promotion.get("promoted_count") or len(proof_promotion.get("promoted_threads") or [])) if isinstance(proof_promotion, dict) else 0
        deterministic_count = int(proof_promotion.get("deterministic_count") or 0) if isinstance(proof_promotion, dict) else 0
        elite_count = len(elite_threads) if isinstance(elite_threads, list) else 0
        deterministic_ready = int(proof_strengthener.get("deterministic_ready") or hands_audit.get("deterministic_ready") or 0) if isinstance(proof_strengthener, dict) else 0
        hands_strength = int(hands_audit.get("hands_strength_score") or execution_priority.get("hands_strength_score") or 0) if isinstance(execution_priority, dict) or isinstance(hands_audit, dict) else 0
        if promoted_count:
            decisions.append(BrainDecision("proof", "execute_promoted_proof_threads", "Proof Promotion Engine converted reasoning into deterministic bounded proof threads; prioritize these over more suspect volume.", 99, ["PROOF_PROMOTION_ENGINE.json", "EXECUTION_PRIORITY_PLAN.json"]))
        if elite_count and deterministic_ready and hands_strength >= 80:
            decisions.append(BrainDecision("hands", "trust_elite_hands_plan", "Proof Thread Strengthener produced elite deterministic threads; hands are strong enough to carry the cortex reasoning.", 100, ["ELITE_PROOF_THREADS.json", "HANDS_STRENGTH_AUDIT.json", "PROMOTED_EXECUTION_TASKS.json"]))
        elif deterministic_count and hands_strength >= 70:
            decisions.append(BrainDecision("hands", "trust_execution_priority_plan", "Execution planner produced a strong bounded action plan: the hands can carry the cortex reasoning.", 98, ["DETERMINISTIC_PROOF_THREADS.json", "PROMOTED_EXECUTION_TASKS.json"]))
        elif isinstance(execution_priority, dict) and execution_priority:
            decisions.append(BrainDecision("hands", "strengthen_execution_plan", "Execution plan exists but hands-strength is below elite threshold; promote more deterministic threads before broad hunting.", 89, ["EXECUTION_PRIORITY_PLAN.json"]))
        if isinstance(state_graph, dict) and state_graph.get("transitions"):
            decisions.append(BrainDecision("state", "hunt_state_transitions", "State graph detected account transitions; hunt capability jumps rather than isolated endpoints.", 96, ["STATE_GRAPH_ENGINE.json"]))
        if isinstance(capability_graph, dict) and capability_graph.get("edges"):
            decisions.append(BrainDecision("capability", "promote_capability_edges", "Capability graph links low signals to higher safe-boundary capabilities.", 95, ["CAPABILITY_GRAPH.json", "BOUNDARY_LADDER.json"]))
        if memory_result.request_count == 0:
            decisions.append(BrainDecision("intake", "capture_required", "No captured requests. Hunters must not waste cycles on empty input.", 100, ["attacker", "victim"]))
        elif audit.get("paired_endpoint_count", 0) < 3:
            decisions.append(BrainDecision("intake", "pair_more_flows", "Low attacker/victim endpoint overlap; ownership checks need paired evidence.", 95, ["capture", "same_flows"]))
        elif memory_result.not_checked_count > 0:
            decisions.append(BrainDecision("verify", "rank_unchecked_high_value", "Memory found unchecked/observed endpoints; run focused verification before broad discovery.", 88, ["UNIFIED_MEMORY.json"]))
        if memory_result.duplicate_rows:
            decisions.append(BrainDecision("memory", "dedupe_before_execute", "Repeated report rows detected; task queue must collapse duplicates before executor.", 82, ["UNIFIED_MEMORY.json", "ORGANISM_TASK_QUEUE.json"]))
        if isinstance(boundary_ladders, list) and boundary_ladders:
            decisions.append(BrainDecision("boundary", "walk_highest_safe_ladder", "Boundary ladder found multi-step escalation paths; pursue highest safe boundary, not isolated small findings.", 93, ["BOUNDARY_LADDER.json", "SAFE_CONFIRMATION_BOUNDARY.json"]))
        if isinstance(quality_gate, dict) and quality_gate.get("verdict") in {"NOT_READY_FIX_BLOCKERS", "WEAK_RUN_REPAIR_REQUIRED"}:
            blockers.append(f"POST_CAPTURE_QUALITY:{quality_gate.get('verdict')} score={quality_gate.get('score')}")
            decisions.insert(0, BrainDecision("quality", "repair_post_capture_blockers", "Post-capture quality gate found blockers; repair before trusting proof output.", 99, ["POST_CAPTURE_QUALITY_GATE.json"]))
        if any("EMPTY_ACCOUNT_ATTACK_SURFACE" in b for b in blockers):
            decisions.append(BrainDecision("empty_account", "activate_empty_account_ladder", "Sparse/pre-KYC account is a primary boundary surface; escalate observed crumbs through empty-account strategy instead of downgrading the run.", 94, ["EMPTY_ACCOUNT_STRATEGY.json", "BOUNDARY_LADDER.json"]))
            blockers = [b for b in blockers if "EMPTY_ACCOUNT_ATTACK_SURFACE" not in b]
        if any("NO_READY" in b for b in blockers):
            if promoted_count or deterministic_count:
                decisions.append(BrainDecision("plan", "use_promoted_proof_threads", "No old-style ready chains yet, but promoted deterministic proof threads exist; use the hands plan instead of calling the run weak.", 90, ["PROOF_PROMOTION_ENGINE.json", "EXECUTION_PRIORITY_PLAN.json"]))
                blockers = [b for b in blockers if "NO_READY" not in b]
            elif isinstance(state_graph, dict) and state_graph.get("transitions"):
                decisions.append(BrainDecision("plan", "convert_state_graph_to_chains", "No old-style ready chains yet, but state transitions exist; convert them into boundary ladders instead of calling run weak.", 86, ["STATE_GRAPH_ENGINE.json", "CAPABILITY_GRAPH.json", "BOUNDARY_LADDER.json"]))
                blockers = [b for b in blockers if "NO_READY" not in b]
            else:
                decisions.append(BrainDecision("plan", "build_more_context", "No ready chains yet; build bounded context and ladders before executor.", 78, ["LIVING_CONTEXT.json", "EMPTY_ACCOUNT_STRATEGY.json"]))
        if not any(d.action == "capture_required" for d in decisions):
            decisions.append(BrainDecision("boundary", "safe_boundary_closure", "Promote only proof-quality items to boundary-ready; avoid re-running terminal checked items.", 76, ["SAFE_CONFIRMATION_BOUNDARY.json", "UNIFIED_MEMORY.json"]))
        errored = []
        if isinstance(full, dict):
            for st in full.get("stages", []) or []:
                if st.get("status") not in {None, "OK"}:
                    errored.append(f"{st.get('name')}:{st.get('status')}")
        if errored:
            blockers.extend(errored[:20])
            decisions.insert(0, BrainDecision("health", "repair_failed_stages", "One or more stages failed/interrupted; repair before trusting final report.", 98, errored[:10]))

        score = self._score(audit, memory_result, blockers, errored)
        readiness = self._readiness(score, blockers, memory_result)
        result = ControlBrainResult(
            generated_at=time.time(), run_phase=phase, readiness=readiness, organism_score=score,
            blockers=list(dict.fromkeys(blockers))[:60], decisions=decisions[:40],
            duplicate_modules={"legacy_or_experimental": registry.get("legacy_or_experimental", {}), "orphan_modules": registry.get("orphan_modules", [])},
            missing_reports=missing, memory={**mem, "semantic_cortex": {"families": len(cortex_map.get("semantic_families", {}) or {}), "contradictions": len(contradictions), "next_best_actions": len(next_actions)}, "boundary_ladders": len(boundary_ladders) if isinstance(boundary_ladders, list) else 0, "hypothesis_pool_items": pool_total if 'pool_total' in locals() else 0, "hypothesis_pool_executable": pool_exec if 'pool_exec' in locals() else 0, "promoted_proof_threads": promoted_count if 'promoted_count' in locals() else 0, "deterministic_proof_threads": deterministic_count if 'deterministic_count' in locals() else 0, "elite_proof_threads": elite_count if 'elite_count' in locals() else 0, "deterministic_ready_threads": deterministic_ready if 'deterministic_ready' in locals() else 0, "hands_strength_score": hands_strength if 'hands_strength' in locals() else 0, "micro_signals": micro_count if 'micro_count' in locals() else 0, "top3_directions": direction_count if 'direction_count' in locals() else 0, "state_transitions": len(state_graph.get("transitions") or []) if isinstance(state_graph, dict) else 0, "capability_edges": len(capability_graph.get("edges") or []) if isinstance(capability_graph, dict) else 0, "account_surface": capability_graph.get("account_surface") if isinstance(capability_graph, dict) else None, "post_capture_quality": quality_gate.get("verdict") if isinstance(quality_gate, dict) else None},
        )
        self.write(result)
        return result

    def _project_root(self) -> Path:
        return Path(__file__).resolve().parents[2]

    def _score(self, audit: dict[str, Any], memory: Any, blockers: list[str], errored: list[str]) -> int:
        score = 100
        effective_blockers = [b for b in blockers if "EMPTY_ACCOUNT_ATTACK_SURFACE" not in str(b)]
        score -= min(50, 12 * len(effective_blockers))
        score -= min(35, 18 * len(errored))
        if getattr(memory, "request_count", 0) == 0:
            score -= 45
        if audit.get("paired_endpoint_count", 0) < 3:
            score -= 20
        if getattr(memory, "duplicate_rows", 0):
            score -= min(15, getattr(memory, "duplicate_rows", 0))
        if getattr(memory, "checked_count", 0):
            score += min(10, getattr(memory, "checked_count", 0))
        return max(0, min(100, score))

    def _readiness(self, score: int, blockers: list[str], memory: Any) -> str:
        if getattr(memory, "request_count", 0) == 0:
            return "NEED_CAPTURE"
        if any("MISSING_ATTACKER_OR_VICTIM" in b for b in blockers):
            return "NEED_DUAL_ROLE_CAPTURE"
        if any("LOW_PAIRED" in b for b in blockers):
            return "NEED_PAIRING"
        if score >= 80:
            return "READY_FOR_BOUNDARY_HUNT"
        if score >= 55:
            return "PARTIAL_READY_NEEDS_FOCUS"
        return "PIPELINE_NEEDS_REPAIR"

    def write(self, result: ControlBrainResult) -> None:
        _write_json(self.reports_dir / "CONTROL_BRAIN.json", asdict(result))
        lines = ["# ALIS X — Control Brain", "", "Single authoritative run decision layer.", "",
                 f"- phase: **{result.run_phase}**", f"- readiness: **{result.readiness}**", f"- organism_score: **{result.organism_score}/100**", "", "## Decisions"]
        for d in result.decisions:
            lines.append(f"- priority={d.priority} stage=`{d.stage}` action=`{d.action}` — {d.reason}")
        lines += ["", "## Semantic cortex"]
        sc = result.memory.get("semantic_cortex", {}) if isinstance(result.memory, dict) else {}
        lines += [f"- families: **{sc.get('families', 0)}**", f"- contradictions: **{sc.get('contradictions', 0)}**", f"- next_best_actions: **{sc.get('next_best_actions', 0)}**"]
        lines += ["", "## Universal hunt / state / capability / boundary", f"- micro_signals: **{result.memory.get('micro_signals', 0) if isinstance(result.memory, dict) else 0}**", f"- top3_directions: **{result.memory.get('top3_directions', 0) if isinstance(result.memory, dict) else 0}**", f"- state_transitions: **{result.memory.get('state_transitions', 0) if isinstance(result.memory, dict) else 0}**", f"- capability_edges: **{result.memory.get('capability_edges', 0) if isinstance(result.memory, dict) else 0}**", f"- account_surface: `{result.memory.get('account_surface') if isinstance(result.memory, dict) else None}`", f"- boundary_ladders: **{result.memory.get('boundary_ladders', 0) if isinstance(result.memory, dict) else 0}**", f"- hypothesis_pool_items: **{result.memory.get('hypothesis_pool_items', 0) if isinstance(result.memory, dict) else 0}**", f"- hypothesis_pool_executable: **{result.memory.get('hypothesis_pool_executable', 0) if isinstance(result.memory, dict) else 0}**", f"- elite_proof_threads: **{result.memory.get('elite_proof_threads', 0) if isinstance(result.memory, dict) else 0}**", f"- deterministic_ready_threads: **{result.memory.get('deterministic_ready_threads', 0) if isinstance(result.memory, dict) else 0}**", f"- hands_strength_score: **{result.memory.get('hands_strength_score', 0) if isinstance(result.memory, dict) else 0}/100**", f"- post_capture_quality: `{result.memory.get('post_capture_quality') if isinstance(result.memory, dict) else None}`"]
        lines += ["", "## Blockers"]
        lines += [f"- `{b}`" for b in result.blockers] or ["- none"]
        lines += ["", "## Duplicate / legacy modules"]
        legacy = result.duplicate_modules.get("legacy_or_experimental") if isinstance(result.duplicate_modules, dict) else {}
        if legacy:
            for k, v in sorted(legacy.items()):
                lines.append(f"- `{k}` → {v}")
        else:
            lines.append("- none")
        lines += ["", "## Missing canonical reports"]
        lines += [f"- `{x}`" for x in result.missing_reports[:60]] or ["- none"]
        (self.reports_dir / "CONTROL_BRAIN.md").write_text("\n".join(lines), encoding="utf-8")


def run_control_brain(input_dir: str | Path = "data/input", reports_dir: str | Path = "data/reports", proofs_dir: str | Path = "data/proofs", *, phase: str = "post") -> ControlBrainResult:
    return ControlBrain(input_dir, reports_dir, proofs_dir).run(phase=phase)
