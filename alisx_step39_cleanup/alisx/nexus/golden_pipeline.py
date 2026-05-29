from __future__ import annotations

"""ALIS X Golden Pipeline.

This module is the canonical, de-duplicated execution spine for the organism.
It does not add another brain above the project. It wires the existing organs
through one decision loop:

    intake -> model -> semantic cortex -> plan -> verify -> bounded execute
    -> safe boundary -> proof -> memory -> control decision -> operator summary

Legacy/heavy modules remain available behind their own CLI/env switches, but the
normal full-auto path should flow through this file so every run has one owner,
one memory checkpoint, and one final verdict.
"""

import json
import os
from alisx.core.env_policy import lab_max_power_enabled
import time
from dataclasses import asdict
from pathlib import Path
from typing import Any, Callable

from alisx.core.loader import load_dir
from alisx.core.env_policy import env_target_url, env_bool
from alisx.core.nexus_pipeline import NexusPipeline
from alisx.core.target_filter import filter_envelopes_to_target
from alisx.nexus.full_auto import FullAutoResult, StageResult, _stage, _write_full_auto_report, _write_pipeline_health
from alisx.nexus.runtime_trace import short_summary
from alisx.nexus.role_policy import describe_policy

TRUTHY = {"1", "true", "yes", "on"}

GOLDEN_STAGE_ORDER = [
    "release_gate_pre",
    "env_runtime_policy",
    "pipeline_audit_pre",
    "paired_capture_guard",
    "golden_stop_no_capture",
    "report_freshness_guard",
    "adaptive_noise_suppression",
    "module_registry_pre",
    "unified_memory_pre",
    "control_brain_pre",
    "organism_action_gate_pre",
    "nexus_build",
    "crumb_expander",
    "graphql_operation_inventory",
    "target_intelligence",
    "browser_runtime",
    "graphql_engine",
    "websocket_engine",
    "recon_surface_mapping",
    "account_state_matrix",
    "identity_lab",
    "object_tracker",
    "entity_warehouse",
    "living_context",
    "empty_account_strategist",
    "state_graph_engine",
    "workflow_state_machine",
    "capability_graph",
    "human_paced_guard",
    "state_restoration",
    "route_memory_replay",
    "live_replay_core",
    "async_browser_stability_pre",
    "ai_product_model",
    "semantic_cortex",
    "micro_signal_hunter",
    "top3_direction_engine",
    "differential_engine",
    "mutation_engine",
    "threat_graph",
    "prioritization_engine",
    "state_violation_engine",
    "guarded_executor",
    "replay_harness",
    "hypothesis_intuition_engine",
    "adaptive_strategy_engine",
    "offensive_curiosity_scorer_hypothesis",
    "organism_action_gate_plan",
    "deep_scenario_library",
    "target_profile_packs",
    "enterprise_scenario_pack",
    "scenario_engine",
    "account_state_builder",
    "active_verify_legacy_optional",
    "wide_hunter_hypothesis_optional",
    "precision_hunter_hypothesis_optional",
    "replay_reliability",
    "guided_hunter",
    "novice_triage_hypothesis",
    "chain_builder",
    "adaptive_planner",
    "logic_fusion_hypothesis",
    "high_order_business_logic",
    "business_logic_director",
    "impact_chain_engine",
    "final_chain_synthesizer_hypothesis",
    "proof_promotion_engine",
    "proof_thread_strengthener",
    "ownership_lineage_engine",
    "ownership_precision_filter",
    "adaptive_replay_rescue",
    "deterministic_replay_core",
    "proof_convergence_engine",
    "organism_action_gate_proof",
    "bug_class_playbooks",
    "execution_priority_planner",
    "ownership_proof_engine_pre",
    "organism_architect",
    "unified_executor",
    "universal_exploit_core",
    "proof_completion_engine_pre",
    "hypothesis_pool",
    "control_brain_plan",

    "proof_completion_engine_post",
    "universal_exploit_core_completion",
    "hypothesis_pool_completion",

    "safe_confirmation_boundary",
    "boundary_ladder",
    "ownership_proof_engine_post",
    "proof_core_v3",
    "memory_v3",
    "evaluation_dashboard",
    "root_cause_engine",
    "strategic_memory",
    "noise_control",
    "unified_memory_post",
    "pipeline_audit_post",
    "control_brain_post",
    "module_effectiveness",
    "final_operator_summary",
    "super_operator_brief",
    "production_readiness_final",
    "post_capture_quality_gate",
    "async_browser_stability_post",
    "organism_manifest",
    "nervous_system_integrity",
    "ui_automation",
    "release_gate_post",
]

LEGACY_STAGES_RETIRED_FROM_GOLDEN = {
    "ai_orchestrator": "merged into semantic_cortex",
    "ai_reasoning_orchestrator": "renamed/canonicalized as semantic_cortex",
        "six_cycle_orchestrator": "heavy optional mode, not canonical pipeline",
    "task_runner_pursuit_pass": "deduped into one canonical task_runner pass",
    "task_runner_focused_hunt_pass": "deduped into one canonical task_runner pass",
    "ownership_after_pursuit": "deduped into ownership_proof_engine_post",
    "ownership_after_focused_hunt": "deduped into ownership_proof_engine_post",
    "true_confirmed_after_pursuit": "deduped into true_confirmed_verifier_post",
    "true_confirmed_after_focused_hunt": "deduped into true_confirmed_verifier_post",
    "focused_hunt_mode": "specialist remains available, not canonical spine",
    "relentless_investigator": "specialist remains available, not canonical spine",
    "finding_pursuit_engine": "specialist remains available, not canonical spine",
}


def _enabled(name: str, default: bool = True) -> bool:
    return os.getenv(name, "true" if default else "false").strip().lower() in TRUTHY


def _write_golden_manifest(reports_dir: Path, executed: list[StageResult] | None = None) -> None:
    executed_names = [s.name for s in executed or []]
    data = {
        "pipeline": "ALIS_GOLDEN_PIPELINE",
        "version": "1.0",
        "purpose": "single canonical organism spine; legacy modules are specialists or compatibility wrappers",
        "canonical_stage_order": GOLDEN_STAGE_ORDER,
        "executed_stages": executed_names,
        "retired_from_golden": LEGACY_STAGES_RETIRED_FROM_GOLDEN,
        "role_policy": describe_policy(),
        "principles": [
            "one control brain",
            "one semantic cortex",
            "one unified memory checkpoint before and after execution",
            "one bounded task runner pass",
            "one safe boundary pass",
            "one final operator verdict",
            "only canonical alisx.decisions.DecisionEngine may emit final decisions",
            "hypothesis generators cannot be decision sources",
        ],
    }
    (reports_dir / "GOLDEN_PIPELINE.json").write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    lines = [
        "# ALIS X — Golden Pipeline",
        "",
        "Canonical de-duplicated spine for full-auto runs.",
        "",
        "## Principles",
        "- one control brain",
        "- one semantic cortex",
        "- one unified memory",
        "- one bounded task runner pass",
        "- one safe boundary pass",
        "- one final operator verdict",
        "",
        "## Canonical order",
    ]
    lines += [f"{i}. `{name}`" for i, name in enumerate(GOLDEN_STAGE_ORDER, 1)]
    lines += ["", "## Legacy stages retired from canonical full-auto"]
    lines += [f"- `{k}` → {v}" for k, v in sorted(LEGACY_STAGES_RETIRED_FROM_GOLDEN.items())]
    if executed_names:
        lines += ["", "## Executed in this run"] + [f"- `{x}`" for x in executed_names]
    (reports_dir / "GOLDEN_PIPELINE.md").write_text("\n".join(lines), encoding="utf-8")


def _as_stage_payload(value: Any) -> tuple[Any, dict[str, Any]]:
    """Normalize arbitrary module returns for the shared StageResult writer."""
    if isinstance(value, tuple):
        return value
    if isinstance(value, list):
        return value, {}
    if value is None:
        return [], {}
    try:
        return [], asdict(value)
    except Exception:
        if isinstance(value, dict):
            return [], value
        return [], {"result_type": type(value).__name__}


def run_golden_pipeline(
    input_dir: str | Path = "data/input",
    reports_dir: str | Path = "data/reports",
    proofs_dir: str | Path = "data/proofs",
    *,
    attacker_cdp: str | None = None,
    victim_cdp: str | None = None,
    min_score: int = 25,
    top: int = 120,
    ui_level: int | None = None,
    ui_max_actions: int | None = None,
    run_ui: bool | None = None,
) -> FullAutoResult:
    input_dir = Path(input_dir); reports_dir = Path(reports_dir); proofs_dir = Path(proofs_dir)
    reports_dir.mkdir(parents=True, exist_ok=True); proofs_dir.mkdir(parents=True, exist_ok=True)
    started = time.time()
    stages: list[StageResult] = []
    _write_golden_manifest(reports_dir)

    def append_stage(name: str, fn: Callable[[], Any], reports: list[str] | None = None, *, env: str | None = None, default: bool = True) -> None:
        if env and not _enabled(env, default):
            return
        if any(s.name == name for s in stages):
            stages.append(StageResult(name=name, status="SKIPPED_DUPLICATE", summary={"reason": "already executed by golden pipeline"}, reports=reports or []))
            return
        st = _stage(name, lambda: _as_stage_payload(fn()), reports, reports_dir=reports_dir)
        stages.append(st)
        partial = FullAutoResult(started, time.time(), str(input_dir), str(reports_dir), str(proofs_dir), stages)
        try:
            _write_full_auto_report(partial, reports_dir)
            _write_pipeline_health(partial, reports_dir, proofs_dir)
            _write_golden_manifest(reports_dir, stages)
        except Exception:
            pass

    def _gate_permission(stage: str) -> dict[str, Any]:
        try:
            return __import__("alisx.nexus.organism_action_gate", fromlist=["permission_for"]).permission_for(stage, reports_dir=reports_dir)
        except Exception:
            return {"stage": stage, "permission": "ALLOW", "max_targets": 0, "max_elapsed_sec": 0, "reason": "gate unavailable; compatibility allow"}

    def append_controlled_stage(name: str, fn_factory: Callable[[dict[str, Any]], Any], reports: list[str] | None = None, *, env: str | None = None, default: bool = True) -> None:
        perm = _gate_permission(name)
        if perm.get("permission") in {"SKIP", "DENY", "GUIDED_ONLY"} and not lab_max_power_enabled():
            stages.append(StageResult(name=name, status="SKIPPED_BY_ORGANISM_GATE", summary={"permission": perm}, reports=reports or []))
            partial = FullAutoResult(started, time.time(), str(input_dir), str(reports_dir), str(proofs_dir), stages)
            try:
                _write_full_auto_report(partial, reports_dir); _write_pipeline_health(partial, reports_dir, proofs_dir); _write_golden_manifest(reports_dir, stages)
            except Exception:
                pass
            return
        append_stage(name, lambda: fn_factory(perm), reports, env=env, default=default)

    append_stage("release_gate_pre", lambda: __import__("alisx.nexus.release_gate", fromlist=["run_release_gate"]).run_release_gate(input_dir=input_dir, reports_dir=reports_dir, proofs_dir=proofs_dir, phase="preflight"), ["RELEASE_GATE.md", "RELEASE_GATE.json"])
    append_stage("env_runtime_policy", lambda: __import__("alisx.nexus.env_policy", fromlist=["runtime_policy"]).runtime_policy().write_report(reports_dir) or __import__("alisx.nexus.env_policy", fromlist=["runtime_policy"]).runtime_policy(), ["ENV_RUNTIME_POLICY.md", "ENV_RUNTIME_POLICY.json"])
    # Intake, registry, memory, and pre-run decision. These stages may run even
    # with an empty capture; they explain what is missing instead of fabricating work.
    append_stage("pipeline_audit_pre", lambda: __import__("alisx.nexus.pipeline_auditor", fromlist=["run_pipeline_auditor"]).run_pipeline_auditor(input_dir=input_dir, reports_dir=reports_dir), ["PIPELINE_AUDIT.md", "PIPELINE_AUDIT.json"], env="ALISX_PIPELINE_AUDITOR")
    append_stage("paired_capture_guard", lambda: __import__("alisx.nexus.paired_capture_guard", fromlist=["run_paired_capture_guard"]).run_paired_capture_guard(input_dir=input_dir, reports_dir=reports_dir), ["PAIRED_CAPTURE_GUARD.md", "PAIRED_CAPTURE_GUARD.json"], env="ALISX_PAIRED_CAPTURE_GUARD")
    append_stage("report_freshness_guard", lambda: __import__("alisx.nexus.report_freshness_guard", fromlist=["run_report_freshness_guard"]).run_report_freshness_guard(input_dir=input_dir, reports_dir=reports_dir), ["REPORT_FRESHNESS_GUARD.md", "REPORT_FRESHNESS_GUARD.json"], env="ALISX_REPORT_FRESHNESS_GUARD")
    append_stage("adaptive_noise_suppression", lambda: __import__("alisx.nexus.adaptive_noise_suppression", fromlist=["run_adaptive_noise_suppression"]).run_adaptive_noise_suppression(input_dir=input_dir, reports_dir=reports_dir), ["ADAPTIVE_NOISE_SUPPRESSION.md", "ADAPTIVE_NOISE_SUPPRESSION.json"], env="ALISX_ADAPTIVE_NOISE_SUPPRESSION")
    # Heavy stages may use a curated copy produced by adaptive_noise_suppression.
    heavy_input_dir = input_dir
    try:
        ans_path = reports_dir / "ADAPTIVE_NOISE_SUPPRESSION.json"
        if _enabled("ALISX_USE_FILTERED_INPUT", True) and ans_path.exists():
            ans = json.loads(ans_path.read_text(encoding="utf-8"))
            candidate = Path(ans.get("filtered_input_dir") or "")
            if candidate.exists() and len(load_dir(candidate)) > 0:
                heavy_input_dir = candidate
    except Exception:
        heavy_input_dir = input_dir
    append_stage("module_registry_pre", lambda: __import__("alisx.nexus.module_registry", fromlist=["write_module_registry_report"]).write_module_registry_report(reports_dir=reports_dir), ["MODULE_REGISTRY.md", "MODULE_REGISTRY.json"])
    append_stage("unified_memory_pre", lambda: __import__("alisx.nexus.unified_memory", fromlist=["run_unified_memory"]).run_unified_memory(input_dir=input_dir, reports_dir=reports_dir), ["UNIFIED_MEMORY.md", "UNIFIED_MEMORY.json"])
    append_stage("control_brain_pre", lambda: __import__("alisx.nexus.control_brain", fromlist=["run_control_brain"]).run_control_brain(input_dir=input_dir, reports_dir=reports_dir, proofs_dir=proofs_dir, phase="pre"), ["CONTROL_BRAIN.md", "CONTROL_BRAIN.json"], env="ALISX_CONTROL_BRAIN")
    append_stage("organism_action_gate_pre", lambda: __import__("alisx.nexus.organism_action_gate", fromlist=["run_organism_action_gate"]).run_organism_action_gate(input_dir=input_dir, reports_dir=reports_dir), ["ORGANISM_ACTION_GATE.md", "ORGANISM_ACTION_GATE.json"], env="ALISX_ORGANISM_ACTION_GATE")

    # Env-only target is an intake fallback, not a second scanner.  It runs only
    # when the normal/manual capture is empty, then feeds ordinary envelopes into
    # the same NEXUS/semantic/mutation/executor route below.
    target_for_run = env_target_url()
    capture_for_target = filter_envelopes_to_target(load_dir(input_dir), target_for_run) if target_for_run else load_dir(input_dir)
    if len(capture_for_target) == 0 and target_for_run and env_bool("LIVE_TARGET_BOOTSTRAP", True):
        append_stage("target_bootstrap_capture", lambda: __import__("alisx.capture.target_bootstrap", fromlist=["run_target_bootstrap_capture"]).run_target_bootstrap_capture(input_dir=input_dir, reports_dir=reports_dir, target_url=target_for_run), ["TARGET_BOOTSTRAP_CAPTURE.md", "TARGET_BOOTSTRAP_CAPTURE.json"])
        # If bootstrap created method inventory only, keep it as intake context;
        # the existing brain decides how/if to execute, not bootstrap.
        capture_for_target = filter_envelopes_to_target(load_dir(input_dir), target_for_run)

    if _enabled("ALISX_STOP_ON_NO_CAPTURE", True) and len(capture_for_target) == 0:
        append_stage("golden_stop_no_capture", lambda: {
            "readiness": "NEED_CAPTURE",
            "reason": "No captured requests; golden pipeline stopped before model/hunter/executor stages.",
            "next_action": "Capture paired attacker+victim traffic, then rerun full-auto.",
        }, ["GOLDEN_PIPELINE.md", "CONTROL_BRAIN.md", "UNIFIED_MEMORY.md"])
        finished = time.time()
        result = FullAutoResult(started, finished, str(input_dir), str(reports_dir), str(proofs_dir), stages)
        _write_full_auto_report(result, reports_dir); _write_pipeline_health(result, reports_dir, proofs_dir); _write_golden_manifest(reports_dir, stages)
        return result

    def nexus_stage() -> dict[str, Any]:
        nx = NexusPipeline(heavy_input_dir, reports_dir).run(min_score)
        return {
            "requests": len(nx.state.requests),
            "objects": len(nx.objects),
            "endpoints": len(nx.endpoints),
            "invariants": len(nx.invariants),
            "hypotheses": len(nx.hypotheses),
            "coverage_debt": len(nx.coverage_debt),
        }

    append_stage("nexus_build", nexus_stage, ["NEXUS_PLAN.md", "NEXUS_COVERAGE_DEBT.md", "NEXUS_EXHIBIT.md"])
    append_stage("crumb_expander", lambda: __import__("alisx.nexus.crumb_expander", fromlist=["run_crumb_expander"]).run_crumb_expander(input_dir=heavy_input_dir, reports_dir=reports_dir), ["CRUMB_EXPANDER.md", "CRUMB_EXPANDER.json", "CRUMB_DISCOVERY_TASKS.json"], env="ALISX_CRUMB_EXPANDER")
    append_stage("graphql_operation_inventory", lambda: __import__("alisx.nexus.graphql_operation_inventory", fromlist=["run_graphql_inventory"]).run_graphql_inventory(input_dir=heavy_input_dir, reports_dir=reports_dir, top=min(top * 2, 250)), ["GRAPHQL_OPERATION_INVENTORY.md", "GRAPHQL_OPERATION_INVENTORY.json"], env="ALISX_GRAPHQL_OPERATION_INVENTORY")
    append_stage("target_intelligence", lambda: __import__("alisx.nexus.target_intelligence", fromlist=["run_target_intelligence"]).run_target_intelligence(input_dir=heavy_input_dir, reports_dir=reports_dir), ["TARGET_INTELLIGENCE.md", "TARGET_INTELLIGENCE.json"], env="ALISX_TARGET_INTELLIGENCE")
    append_stage("browser_runtime", lambda: __import__("alisx.nexus.browser_runtime", fromlist=["run_browser_runtime_instrumentation"]).run_browser_runtime_instrumentation(input_dir=heavy_input_dir, reports_dir=reports_dir, top=min(top * 3, 500)), ["BROWSER_RUNTIME.md", "BROWSER_RUNTIME.json", "BROWSER_RUNTIME_HOOK.js", "BROWSER_RUNTIME_PRELOAD.js"], env="ALISX_BROWSER_RUNTIME")
    append_stage("graphql_engine", lambda: __import__("alisx.nexus.graphql_engine", fromlist=["run_graphql_engine"]).run_graphql_engine(input_dir=heavy_input_dir, reports_dir=reports_dir, top=min(top * 3, 500)), ["GRAPHQL_ENGINE.md", "GRAPHQL_ENGINE.json"], env="ALISX_GRAPHQL_ENGINE")
    append_stage("websocket_engine", lambda: __import__("alisx.nexus.websocket_engine", fromlist=["run_websocket_engine"]).run_websocket_engine(input_dir=heavy_input_dir, reports_dir=reports_dir, top=min(top * 3, 500)), ["WEBSOCKET_ENGINE.md", "WEBSOCKET_ENGINE.json"], env="ALISX_WEBSOCKET_ENGINE")
    append_stage("recon_surface_mapping", lambda: __import__("alisx.nexus.recon", fromlist=["run_recon_surface_mapping"]).run_recon_surface_mapping(input_dir=heavy_input_dir, reports_dir=reports_dir, top=min(top * 5, 1200)), ["RECON_SURFACE.md", "RECON_SURFACE.json"], env="ALISX_RECON_SURFACE")
    append_stage("account_state_matrix", lambda: __import__("alisx.nexus.account_state_matrix", fromlist=["run_account_state_matrix"]).run_account_state_matrix(input_dir=heavy_input_dir, reports_dir=reports_dir), ["ACCOUNT_STATE_MATRIX.md", "ACCOUNT_STATE_MATRIX.json"], env="ALISX_ACCOUNT_STATE_MATRIX")
    append_stage("identity_lab", lambda: __import__("alisx.nexus.identity_lab", fromlist=["run_identity_lab"]).run_identity_lab(input_dir=heavy_input_dir, reports_dir=reports_dir, top=min(top * 2, 260)), ["IDENTITY_LAB.md", "IDENTITY_LAB.json"], env="ALISX_IDENTITY_LAB")
    append_stage("object_tracker", lambda: __import__("alisx.nexus.object_tracker", fromlist=["run_object_tracker"]).run_object_tracker(input_dir=heavy_input_dir, reports_dir=reports_dir, top=min(top * 4, 800)), ["OBJECT_TRACKER.md", "OBJECT_TRACKER.json"], env="ALISX_OBJECT_TRACKER")
    append_stage("entity_warehouse", lambda: __import__("alisx.nexus.entity_warehouse", fromlist=["run_entity_warehouse"]).run_entity_warehouse(input_dir=heavy_input_dir, reports_dir=reports_dir), ["ENTITY_WAREHOUSE.md", "ENTITY_WAREHOUSE.json"], env="ALISX_ENTITY_WAREHOUSE")
    append_stage("living_context", lambda: __import__("alisx.nexus.living_context", fromlist=["run_living_context"]).run_living_context(input_dir=heavy_input_dir, reports_dir=reports_dir), ["LIVING_CONTEXT.md", "LIVING_CONTEXT.json"], env="ALISX_LIVING_CONTEXT")
    append_stage("empty_account_strategist", lambda: __import__("alisx.nexus.empty_account_strategist", fromlist=["run_empty_account_strategist"]).run_empty_account_strategist(input_dir=heavy_input_dir, reports_dir=reports_dir, top=min(top, 60)), ["EMPTY_ACCOUNT_STRATEGY.md", "EMPTY_ACCOUNT_STRATEGY.json"], env="ALISX_EMPTY_ACCOUNT_STRATEGIST")
    append_stage("state_graph_engine", lambda: __import__("alisx.nexus.state_graph_engine", fromlist=["run_state_graph_engine"]).run_state_graph_engine(input_dir=heavy_input_dir, reports_dir=reports_dir, top=min(top, 100)), ["STATE_GRAPH_ENGINE.md", "STATE_GRAPH_ENGINE.json"], env="ALISX_STATE_GRAPH_ENGINE")
    append_stage("workflow_state_machine", lambda: __import__("alisx.nexus.workflow", fromlist=["run_workflow_state_machine"]).run_workflow_state_machine(input_dir=heavy_input_dir, reports_dir=reports_dir, top=min(top * 2, 240)), ["WORKFLOW_STATE_MACHINE.md", "WORKFLOW_STATE_MACHINE.json"], env="ALISX_WORKFLOW_STATE_MACHINE")
    append_stage("capability_graph", lambda: __import__("alisx.nexus.capability_graph", fromlist=["run_capability_graph"]).run_capability_graph(input_dir=heavy_input_dir, reports_dir=reports_dir, top=min(top, 100)), ["CAPABILITY_GRAPH.md", "CAPABILITY_GRAPH.json"], env="ALISX_CAPABILITY_GRAPH")
    append_stage("human_paced_guard", lambda: __import__("alisx.nexus.human_paced_guard", fromlist=["run_human_paced_guard"]).run_human_paced_guard(reports_dir=reports_dir), ["HUMAN_PACED_GUARD.md", "HUMAN_PACED_GUARD.json"], env="ALISX_HUMAN_PACE")
    append_stage("state_restoration", lambda: __import__("alisx.nexus.state_restoration", fromlist=["run_state_restoration"]).run_state_restoration(input_dir=heavy_input_dir, reports_dir=reports_dir, attacker_cdp=attacker_cdp, victim_cdp=victim_cdp), ["STATE_RESTORATION.md", "STATE_RESTORATION.json"], env="ALISX_STATE_RESTORATION")
    append_stage("route_memory_replay", lambda: __import__("alisx.nexus.route_memory_replay", fromlist=["run_route_memory_replay"]).run_route_memory_replay(input_dir=heavy_input_dir, reports_dir=reports_dir, attacker_cdp=attacker_cdp, victim_cdp=victim_cdp), ["ROUTE_MEMORY_REPLAY.md", "ROUTE_MEMORY_REPLAY.json"], env="ALISX_ROUTE_MEMORY_REPLAY")
    append_stage("live_replay_core", lambda: __import__("alisx.nexus.live_replay_core", fromlist=["run_live_replay_core"]).run_live_replay_core(reports_dir=reports_dir, proofs_dir=proofs_dir), ["LIVE_REPLAY_CORE.md", "LIVE_REPLAY_CORE.json"], env="ALISX_LIVE_REPLAY_CORE")
    append_stage("async_browser_stability_pre", lambda: __import__("alisx.nexus.async_browser_stability", fromlist=["run_async_browser_stability"]).run_async_browser_stability(reports_dir=reports_dir, proofs_dir=proofs_dir), ["ASYNC_BROWSER_STABILITY.md", "ASYNC_BROWSER_STABILITY.json"], env="ALISX_ASYNC_BROWSER_STABILITY")
    append_stage("ai_product_model", lambda: __import__("alisx.nexus.ai_product_model", fromlist=["run_ai_product_model"]).run_ai_product_model(input_dir=heavy_input_dir, reports_dir=reports_dir), ["AI_PRODUCT_MODEL.md", "AI_PRODUCT_MODEL.json"], env="ALISX_AI_PRODUCT_MODEL")

    append_stage("semantic_cortex", lambda: __import__("alisx.nexus.ai_reasoning_orchestrator", fromlist=["run_semantic_cortex"]).run_semantic_cortex(input_dir=heavy_input_dir, reports_dir=reports_dir, proofs_dir=proofs_dir, top=min(top, 120)), ["SEMANTIC_CORTEX.md", "SEMANTIC_CORTEX.json", "SEMANTIC_CORTEX_DIRECTIVES.json"], env="ALISX_SEMANTIC_CORTEX")
    append_stage("micro_signal_hunter", lambda: __import__("alisx.nexus.micro_signal_hunter", fromlist=["run_micro_signal_hunter"]).run_micro_signal_hunter(input_dir=heavy_input_dir, reports_dir=reports_dir, top=min(top * 2, 220)), ["MICRO_SIGNAL_HUNTER.md", "MICRO_SIGNAL_HUNTER.json"], env="ALISX_MICRO_SIGNAL_HUNTER")
    append_stage("top3_direction_engine", lambda: __import__("alisx.nexus.top3_direction_engine", fromlist=["run_top3_direction_engine"]).run_top3_direction_engine(reports_dir=reports_dir, proofs_dir=proofs_dir, top=3), ["TOP3_DIRECTION_ENGINE.md", "TOP3_DIRECTION_ENGINE.json"], env="ALISX_TOP3_DIRECTION_ENGINE")
    append_stage("differential_engine", lambda: __import__("alisx.nexus.differential", fromlist=["run_differential_engine"]).run_differential_engine(input_dir=heavy_input_dir, reports_dir=reports_dir, top=min(top * 4, 500)), ["DIFFERENTIAL_ENGINE.md", "DIFFERENTIAL_ENGINE.json"], env="ALISX_DIFFERENTIAL_ENGINE")
    append_stage("mutation_engine", lambda: __import__("alisx.nexus.mutation", fromlist=["run_mutation_engine"]).run_mutation_engine(input_dir=heavy_input_dir, reports_dir=reports_dir, top=min(top * 4, 500)), ["MUTATION_ENGINE.md", "MUTATION_ENGINE.json"], env="ALISX_MUTATION_ENGINE")
    append_stage("threat_graph", lambda: __import__("alisx.nexus.graph", fromlist=["run_threat_graph"]).run_threat_graph(input_dir=heavy_input_dir, reports_dir=reports_dir, top=min(top * 4, 800)), ["THREAT_GRAPH.md", "THREAT_GRAPH.json", "THREAT_GRAPH.sqlite"], env="ALISX_THREAT_GRAPH")
    append_stage("prioritization_engine", lambda: __import__("alisx.nexus.prioritization", fromlist=["run_prioritization_engine"]).run_prioritization_engine(input_dir=heavy_input_dir, reports_dir=reports_dir, top=min(top * 3, 500)), ["PRIORITIZATION_ENGINE.md", "PRIORITIZATION_ENGINE.json"], env="ALISX_PRIORITIZATION_ENGINE")
    append_stage("state_violation_engine", lambda: __import__("alisx.nexus.state_violation", fromlist=["run_state_violation_engine"]).run_state_violation_engine(input_dir=heavy_input_dir, reports_dir=reports_dir, top=min(top * 2, 240)), ["STATE_VIOLATIONS.md", "STATE_VIOLATIONS.json"], env="ALISX_STATE_VIOLATION")
    append_stage("guarded_executor", lambda: __import__("alisx.nexus.executor", fromlist=["run_guarded_executor"]).run_guarded_executor(input_dir=heavy_input_dir, reports_dir=reports_dir, proofs_dir=proofs_dir, top=min(top, 100)), ["EXECUTION_RESULTS.md", "EXECUTION_RESULTS.json"], env="ALISX_GUARDED_EXECUTOR")
    append_stage("replay_harness", lambda: __import__("alisx.nexus.replay", fromlist=["run_replay_harness"]).run_replay_harness(input_dir=heavy_input_dir, reports_dir=reports_dir, proofs_dir=proofs_dir, top=min(top, 100)), ["REPLAY_HARNESS.md", "REPLAY_HARNESS.json"], env="ALISX_REPLAY_HARNESS")
    append_stage("hypothesis_intuition_engine", lambda: __import__("alisx.nexus.hypothesis_intuition_engine", fromlist=["run_hypothesis_intuition_engine"]).run_hypothesis_intuition_engine(input_dir=heavy_input_dir, reports_dir=reports_dir, proofs_dir=proofs_dir, top=min(top, 24)), ["HYPOTHESIS_INTUITION_ENGINE.md", "HYPOTHESIS_INTUITION_ENGINE.json"], env="ALISX_HYPOTHESIS_INTUITION_ENGINE")
    append_stage("adaptive_strategy_engine", lambda: __import__("alisx.nexus.adaptive_strategy_engine", fromlist=["run_adaptive_strategy_engine"]).run_adaptive_strategy_engine(reports_dir=reports_dir, proofs_dir=proofs_dir, top=min(top, 18)), ["ADAPTIVE_STRATEGY_ENGINE.md", "ADAPTIVE_STRATEGY_ENGINE.json"], env="ALISX_ADAPTIVE_STRATEGY_ENGINE")
    append_stage("offensive_curiosity_scorer_hypothesis", lambda: __import__("alisx.nexus.offensive_curiosity_scorer", fromlist=["run_offensive_curiosity_scorer"]).run_offensive_curiosity_scorer(reports_dir=reports_dir, proofs_dir=proofs_dir, top=min(top, 12)), ["OFFENSIVE_CURIOSITY_SCORER.md", "OFFENSIVE_CURIOSITY_SCORER.json"], env="ALISX_OFFENSIVE_CURIOSITY_SCORER")
    append_stage("organism_action_gate_plan", lambda: __import__("alisx.nexus.organism_action_gate", fromlist=["run_organism_action_gate"]).run_organism_action_gate(input_dir=heavy_input_dir, reports_dir=reports_dir), ["ORGANISM_ACTION_GATE.md", "ORGANISM_ACTION_GATE.json"], env="ALISX_ORGANISM_ACTION_GATE")

    append_stage("deep_scenario_library", lambda: __import__("alisx.nexus.deep_scenario_library", fromlist=["run_deep_scenario_library"]).run_deep_scenario_library(reports_dir=reports_dir), ["DEEP_SCENARIO_LIBRARY.md", "DEEP_SCENARIO_LIBRARY.json"], env="ALISX_DEEP_SCENARIO_LIBRARY")
    append_stage("target_profile_packs", lambda: __import__("alisx.nexus.target_profile_packs", fromlist=["run_target_profile_packs"]).run_target_profile_packs(input_dir=heavy_input_dir, reports_dir=reports_dir), ["TARGET_PROFILE_PACKS.md", "TARGET_PROFILE_PACKS.json"], env="ALISX_TARGET_PROFILE_PACKS")
    append_stage("enterprise_scenario_pack", lambda: __import__("alisx.nexus.enterprise_scenario_pack", fromlist=["run_enterprise_scenario_pack"]).run_enterprise_scenario_pack(input_dir=heavy_input_dir, reports_dir=reports_dir), ["ENTERPRISE_SCENARIO_PACK.md", "ENTERPRISE_SCENARIO_PACK.json"], env="ALISX_ENTERPRISE_SCENARIO_PACK")
    append_stage("scenario_engine", lambda: __import__("alisx.nexus.scenario_engine", fromlist=["run_scenario_engine"]).run_scenario_engine(input_dir=heavy_input_dir, reports_dir=reports_dir, attacker_cdp=attacker_cdp, victim_cdp=victim_cdp, top=min(top, 60)), ["SCENARIO_ENGINE.md", "SCENARIO_ENGINE.json"], env="ALISX_SCENARIO_ENGINE")
    append_stage("account_state_builder", lambda: __import__("alisx.nexus.account_state_builder", fromlist=["run_account_state_builder"]).run_account_state_builder(input_dir=heavy_input_dir, reports_dir=reports_dir), ["ACCOUNT_STATE_BUILDER.md", "ACCOUNT_STATE_BUILDER.json"], env="ALISX_ACCOUNT_STATE_BUILDER")
    append_controlled_stage("active_verify_legacy_optional", lambda perm: __import__("alisx.nexus.active_verify", fromlist=["run_active_verify"]).run_active_verify(input_dir=heavy_input_dir, report_dir=reports_dir, top=max(1, min(int(perm.get("max_targets") or top), 80)), min_score=min_score), ["NEXUS_VERIFIED.md", "NEXUS_VERIFIED.json", "NO_MONEY_HUNTER.md"], env="ALISX_LEGACY_DIRECT_HUNTERS", default=False)
    append_controlled_stage("wide_hunter_hypothesis_optional", lambda perm: __import__("alisx.nexus.wide_hunter", fromlist=["run_wide_hunter"]).run_wide_hunter(input_dir=heavy_input_dir, report_dir=reports_dir, top=max(1, int(perm.get("max_targets") or top)), min_score=min_score, attacker_cdp=attacker_cdp, victim_cdp=victim_cdp), ["WIDE_HUNTER_MATRIX.md", "WIDE_HUNTER_MATRIX.json"], env="ALISX_LEGACY_DIRECT_HUNTERS", default=False)
    append_controlled_stage("precision_hunter_hypothesis_optional", lambda perm: __import__("alisx.nexus.precision_hunter", fromlist=["run_precision_hunter"]).run_precision_hunter(input_dir=heavy_input_dir, report_dir=reports_dir, top=max(1, int(perm.get("max_targets") or top)), min_score=min_score, attacker_cdp=attacker_cdp, victim_cdp=victim_cdp), ["PRECISION_HUNTER.md", "PRECISION_HUNTER.json"], env="ALISX_LEGACY_DIRECT_HUNTERS", default=False)
    append_stage("replay_reliability", lambda: __import__("alisx.nexus.replay_reliability", fromlist=["run_replay_reliability"]).run_replay_reliability(reports_dir=reports_dir), ["REPLAY_RELIABILITY.md", "REPLAY_RELIABILITY.json"], env="ALISX_REPLAY_RELIABILITY")

    append_stage("guided_hunter", lambda: __import__("alisx.nexus.guided_hunter", fromlist=["run_guided_hunter"]).run_guided_hunter(input_dir=heavy_input_dir, reports_dir=reports_dir, top=top, min_score=min_score), ["GUIDED_THINKING_CASES.md", "GUIDED_THINKING_CASES.json"], env="ALISX_GUIDED_HUNTER")
    append_stage("novice_triage_hypothesis", lambda: __import__("alisx.nexus.novice_triage", fromlist=["run_novice_triage"]).run_novice_triage(input_dir=heavy_input_dir, reports_dir=reports_dir, top=top, min_score=min_score), ["NOVICE_START_HERE.md", "NOVICE_START_HERE.json"], env="ALISX_NOVICE_TRIAGE")
    append_stage("chain_builder", lambda: __import__("alisx.nexus.chain_builder", fromlist=["build_chains"]).build_chains(input_dir=heavy_input_dir, reports_dir=reports_dir, top=top), ["CHAIN_BUILDER.md", "CHAIN_BUILDER.json"], env="ALISX_CHAIN_BUILDER")
    append_stage("adaptive_planner", lambda: __import__("alisx.nexus.adaptive_planner", fromlist=["build_adaptive_plan"]).build_adaptive_plan(input_dir=heavy_input_dir, reports_dir=reports_dir, top=top), ["ADAPTIVE_ATTACK_PLANNER.md", "ADAPTIVE_ATTACK_PLANNER.json"], env="ALISX_ADAPTIVE_PLANNER")
    append_stage("logic_fusion_hypothesis", lambda: __import__("alisx.nexus.logic_fusion", fromlist=["build_logic_fusion"]).build_logic_fusion(input_dir=heavy_input_dir, reports_dir=reports_dir, top=top), ["LOGIC_FUSION.md", "LOGIC_FUSION.json"], env="ALISX_LOGIC_FUSION")
    append_stage("high_order_business_logic", lambda: __import__("alisx.nexus.high_order_business_logic", fromlist=["run_high_order_business_logic"]).run_high_order_business_logic(input_dir=heavy_input_dir, reports_dir=reports_dir, top=top), ["HIGH_ORDER_BUSINESS_LOGIC.md", "HIGH_ORDER_BUSINESS_LOGIC.json"], env="ALISX_HIGH_ORDER_BUSINESS_LOGIC")
    append_stage("business_logic_director", lambda: __import__("alisx.nexus.business_logic_director", fromlist=["build_business_logic_director"]).build_business_logic_director(reports_dir=reports_dir), ["BUSINESS_LOGIC_DIRECTOR.md", "BUSINESS_LOGIC_DIRECTOR.json"], env="ALISX_BUSINESS_LOGIC_DIRECTOR")
    append_stage("impact_chain_engine", lambda: __import__("alisx.nexus.impact_chain_engine", fromlist=["run_impact_chain_engine"]).run_impact_chain_engine(reports_dir=reports_dir, top=top), ["IMPACT_CHAINS.md", "IMPACT_CHAINS.json"], env="ALISX_IMPACT_CHAIN_ENGINE")
    append_stage("final_chain_synthesizer_hypothesis", lambda: __import__("alisx.nexus.final_chain_synthesizer", fromlist=["run_final_chain_synthesis"]).run_final_chain_synthesis(input_dir=heavy_input_dir, reports_dir=reports_dir, proofs_dir=proofs_dir, top=top), ["FINAL_CHAIN_SYNTHESIS.md", "FINAL_CHAIN_SYNTHESIS.json"], env="ALISX_FINAL_CHAIN_SYNTHESIZER")
    append_stage("proof_promotion_engine", lambda: __import__("alisx.nexus.proof_promotion_engine", fromlist=["run_proof_promotion_engine"]).run_proof_promotion_engine(reports_dir=reports_dir, proofs_dir=proofs_dir, top=min(top, 75)), ["PROOF_PROMOTION_ENGINE.md", "PROOF_PROMOTION_ENGINE.json", "DETERMINISTIC_PROOF_THREADS.json"], env="ALISX_PROOF_PROMOTION_ENGINE")
    append_stage("proof_thread_strengthener", lambda: __import__("alisx.nexus.proof_thread_strengthener", fromlist=["run_proof_thread_strengthener"]).run_proof_thread_strengthener(reports_dir=reports_dir, proofs_dir=proofs_dir, top=min(top, 50)), ["PROOF_THREAD_STRENGTHENER.md", "PROOF_THREAD_STRENGTHENER.json", "ELITE_PROOF_THREADS.json", "HANDS_STRENGTH_AUDIT.json", "BOUNDED_HANDS_MANIFEST.json"], env="ALISX_PROOF_THREAD_STRENGTHENER")
    append_stage("ownership_lineage_engine", lambda: __import__("alisx.nexus.ownership_lineage_engine", fromlist=["run_ownership_lineage_engine"]).run_ownership_lineage_engine(input_dir=heavy_input_dir, reports_dir=reports_dir, proofs_dir=proofs_dir, top=min(top, 140)), ["OWNERSHIP_LINEAGE_ENGINE.md", "OWNERSHIP_LINEAGE_ENGINE.json"], env="ALISX_OWNERSHIP_LINEAGE_ENGINE")
    append_stage("ownership_precision_filter", lambda: __import__("alisx.nexus.ownership_precision_filter", fromlist=["run_ownership_precision_filter"]).run_ownership_precision_filter(reports_dir=reports_dir, proofs_dir=proofs_dir), ["OWNERSHIP_PRECISION_FILTER.md", "OWNERSHIP_PRECISION_FILTER.json"], env="ALISX_OWNERSHIP_PRECISION_FILTER")
    append_stage("adaptive_replay_rescue", lambda: __import__("alisx.nexus.adaptive_replay_rescue", fromlist=["run_adaptive_replay_rescue"]).run_adaptive_replay_rescue(reports_dir=reports_dir, proofs_dir=proofs_dir, top=min(top, 160)), ["ADAPTIVE_REPLAY_RESCUE.md", "ADAPTIVE_REPLAY_RESCUE.json", "RESCUED_REPLAY_SIGNALS.json"], env="ALISX_ADAPTIVE_REPLAY_RESCUE")
    append_stage("deterministic_replay_core", lambda: __import__("alisx.nexus.deterministic_replay_core", fromlist=["run_deterministic_replay_core"]).run_deterministic_replay_core(reports_dir=reports_dir, proofs_dir=proofs_dir), ["DETERMINISTIC_REPLAY_CORE.md", "DETERMINISTIC_REPLAY_CORE.json"], env="ALISX_DETERMINISTIC_REPLAY_CORE")
    append_stage("proof_convergence_engine", lambda: __import__("alisx.nexus.proof_convergence_engine", fromlist=["run_proof_convergence_engine"]).run_proof_convergence_engine(reports_dir=reports_dir, proofs_dir=proofs_dir, top=min(top, 60)), ["PROOF_CONVERGENCE_ENGINE.md", "PROOF_CONVERGENCE_ENGINE.json", "CONVERGED_PROOF_THREADS.json", "BOUNDED_PROOF_THREADS.json"], env="ALISX_PROOF_CONVERGENCE_ENGINE")
    append_stage("organism_action_gate_proof", lambda: __import__("alisx.nexus.organism_action_gate", fromlist=["run_organism_action_gate"]).run_organism_action_gate(input_dir=heavy_input_dir, reports_dir=reports_dir), ["ORGANISM_ACTION_GATE.md", "ORGANISM_ACTION_GATE.json"], env="ALISX_ORGANISM_ACTION_GATE")
    append_stage("bug_class_playbooks", lambda: __import__("alisx.nexus.bug_class_playbooks", fromlist=["run_bug_class_playbooks"]).run_bug_class_playbooks(input_dir=heavy_input_dir, reports_dir=reports_dir, proofs_dir=proofs_dir, top=max(80, min(top * 2, 300))), ["BUG_CLASS_PLAYBOOKS.md", "BUG_CLASS_PLAYBOOKS.json", "BUG_CLASS_EXECUTION_TASKS.json"], env="ALISX_BUG_CLASS_PLAYBOOKS")
    append_stage("execution_priority_planner", lambda: __import__("alisx.nexus.execution_priority_planner", fromlist=["run_execution_priority_planner"]).run_execution_priority_planner(reports_dir=reports_dir, proofs_dir=proofs_dir, top=min(top, 60)), ["EXECUTION_PRIORITY_PLAN.md", "EXECUTION_PRIORITY_PLAN.json", "PROMOTED_EXECUTION_TASKS.json"], env="ALISX_EXECUTION_PRIORITY_PLANNER")

    append_stage("ownership_proof_engine_pre", lambda: __import__("alisx.nexus.ownership_proof_engine", fromlist=["run_ownership_proof_engine"]).run_ownership_proof_engine(reports_dir=reports_dir, proofs_dir=proofs_dir), ["OWNERSHIP_PROOF_ENGINE.md", "OWNERSHIP_PROOF_ENGINE.json"], env="ALISX_OWNERSHIP_PROOF_ENGINE")

    append_stage("organism_architect", lambda: __import__("alisx.nexus.organism_architect", fromlist=["run_organism_architect"]).run_organism_architect(reports_dir=reports_dir, proofs_dir=proofs_dir, top=top), ["ORGANISM_ARCHITECT.md", "ORGANISM_ARCHITECT.json", "ORGANISM_TASK_QUEUE.json"], env="ALISX_ORGANISM_ARCHITECT")

    # Canonical execution preflight.  These stages must run before the unified
    # executor, otherwise class playbooks/proof threads exist only as reports and
    # never become hand-approved executable tasks.
    append_stage("hypothesis_pool_execution_preflight", lambda: __import__("alisx.nexus.hypothesis_pool", fromlist=["run_hypothesis_pool"]).run_hypothesis_pool(input_dir=heavy_input_dir, reports_dir=reports_dir, proofs_dir=proofs_dir, top=min(top * 2, 300)), ["HYPOTHESIS_POOL.md", "HYPOTHESIS_POOL.json", "HYPOTHESIS_POOL_ACTIVE_TASKS.json"], env="ALISX_HYPOTHESIS_POOL")
    append_stage("control_brain_execution_preflight", lambda: __import__("alisx.nexus.control_brain", fromlist=["run_control_brain"]).run_control_brain(input_dir=heavy_input_dir, reports_dir=reports_dir, proofs_dir=proofs_dir, phase="execution_preflight"), ["CONTROL_BRAIN.md", "CONTROL_BRAIN.json"], env="ALISX_CONTROL_BRAIN")
    append_stage("brain_to_hands_router_execution_preflight", lambda: __import__("alisx.nexus.brain_to_hands_router", fromlist=["run_brain_to_hands_router"]).run_brain_to_hands_router(input_dir=heavy_input_dir, reports_dir=reports_dir, proofs_dir=proofs_dir, top=min(top * 2, 300)), ["BRAIN_TO_HANDS_ROUTER.md", "BRAIN_TO_HANDS_ROUTER.json", "BRAIN_APPROVED_HANDS_QUEUE.json"], env="ALISX_BRAIN_TO_HANDS_ROUTER")
    append_controlled_stage("unified_executor", lambda perm: __import__("alisx.executor.unified_executor", fromlist=["run_unified_executor"]).run_unified_executor(input_dir=heavy_input_dir, reports_dir=reports_dir, proofs_dir=proofs_dir, attacker_cdp=attacker_cdp, victim_cdp=victim_cdp, top=max(1, int(perm.get("max_targets") or min(top * 2, 300)))), ["UNIFIED_EXECUTOR.md", "UNIFIED_EXECUTOR.json", "ACTIVE_HANDS.md", "ACTIVE_HANDS.json", "BRAIN_TO_HANDS_ROUTER.md", "BRAIN_TO_HANDS_ROUTER.json", "TASK_RUNNER.md", "TASK_RUNNER.json", "BUG_CLASS_EXECUTION_ASSURANCE.md", "BUG_CLASS_EXECUTION_ASSURANCE.json"], env="ALISX_UNIFIED_EXECUTOR")
    append_stage("universal_exploit_core", lambda: __import__("alisx.nexus.universal_exploit_core", fromlist=["run_universal_exploit_core"]).run_universal_exploit_core(input_dir=heavy_input_dir, reports_dir=reports_dir, proofs_dir=proofs_dir, top=int(os.getenv("ALISX_UNIVERSAL_EXPLOIT_CORE_TOP", "1000"))), ["UNIVERSAL_EXPLOIT_CORE.md", "UNIVERSAL_EXPLOIT_CORE.json", "UNIVERSAL_EXPLOIT_CORE_TASKS.json"], env="ALISX_UNIVERSAL_EXPLOIT_CORE")
    append_stage("proof_completion_engine_pre", lambda: __import__("alisx.nexus.proof_completion_engine", fromlist=["run_proof_completion_engine"]).run_proof_completion_engine(reports_dir=reports_dir, proofs_dir=proofs_dir, top=min(top, 80)), ["PROOF_COMPLETION_ENGINE.md", "PROOF_COMPLETION_ENGINE.json", "PROOF_COMPLETION_TASKS.json"], env="ALISX_PROOF_COMPLETION_ENGINE")
    append_stage("hypothesis_pool", lambda: __import__("alisx.nexus.hypothesis_pool", fromlist=["run_hypothesis_pool"]).run_hypothesis_pool(input_dir=heavy_input_dir, reports_dir=reports_dir, proofs_dir=proofs_dir, top=min(top * 2, 300)), ["HYPOTHESIS_POOL.md", "HYPOTHESIS_POOL.json", "HYPOTHESIS_POOL_ACTIVE_TASKS.json"], env="ALISX_HYPOTHESIS_POOL")
    append_stage("control_brain_plan", lambda: __import__("alisx.nexus.control_brain", fromlist=["run_control_brain"]).run_control_brain(input_dir=heavy_input_dir, reports_dir=reports_dir, proofs_dir=proofs_dir, phase="plan"), ["CONTROL_BRAIN.md", "CONTROL_BRAIN.json"], env="ALISX_CONTROL_BRAIN")
    append_stage("proof_completion_engine_post", lambda: __import__("alisx.nexus.proof_completion_engine", fromlist=["run_proof_completion_engine"]).run_proof_completion_engine(reports_dir=reports_dir, proofs_dir=proofs_dir, top=min(top, 80)), ["PROOF_COMPLETION_ENGINE.md", "PROOF_COMPLETION_ENGINE.json", "PROOF_COMPLETION_TASKS.json"], env="ALISX_PROOF_COMPLETION_ENGINE")
    append_stage("universal_exploit_core_completion", lambda: __import__("alisx.nexus.universal_exploit_core", fromlist=["run_universal_exploit_core"]).run_universal_exploit_core(input_dir=heavy_input_dir, reports_dir=reports_dir, proofs_dir=proofs_dir, top=int(os.getenv("ALISX_UNIVERSAL_EXPLOIT_CORE_COMPLETION_TOP", "700"))), ["UNIVERSAL_EXPLOIT_CORE.md", "UNIVERSAL_EXPLOIT_CORE.json", "UNIVERSAL_EXPLOIT_CORE_TASKS.json"], env="ALISX_UNIVERSAL_EXPLOIT_CORE")
    append_stage("hypothesis_pool_completion", lambda: __import__("alisx.nexus.hypothesis_pool", fromlist=["run_hypothesis_pool"]).run_hypothesis_pool(input_dir=heavy_input_dir, reports_dir=reports_dir, proofs_dir=proofs_dir, top=min(top, 180)), ["HYPOTHESIS_POOL.md", "HYPOTHESIS_POOL.json", "HYPOTHESIS_POOL_ACTIVE_TASKS.json"], env="ALISX_HYPOTHESIS_POOL")
    append_stage("safe_confirmation_boundary", lambda: __import__("alisx.nexus.safe_confirmation_boundary", fromlist=["run_safe_confirmation_boundary"]).run_safe_confirmation_boundary(reports_dir=reports_dir, proofs_dir=proofs_dir), ["SAFE_CONFIRMATION_BOUNDARY.md", "SAFE_CONFIRMATION_BOUNDARY.json"], env="ALISX_SAFE_CONFIRMATION_BOUNDARY")
    append_stage("boundary_ladder", lambda: __import__("alisx.nexus.boundary_ladder", fromlist=["run_boundary_ladder"]).run_boundary_ladder(reports_dir=reports_dir, proofs_dir=proofs_dir, top=min(top, 40)), ["BOUNDARY_LADDER.md", "BOUNDARY_LADDER.json"], env="ALISX_BOUNDARY_LADDER")
    append_stage("ownership_proof_engine_post", lambda: __import__("alisx.nexus.ownership_proof_engine", fromlist=["run_ownership_proof_engine"]).run_ownership_proof_engine(reports_dir=reports_dir, proofs_dir=proofs_dir), ["OWNERSHIP_PROOF_ENGINE.md", "OWNERSHIP_PROOF_ENGINE.json"], env="ALISX_OWNERSHIP_PROOF_ENGINE")
    append_stage("proof_core_v3", lambda: __import__("alisx.nexus.proof_v3", fromlist=["run_proof_core_v3"]).run_proof_core_v3(reports_dir=reports_dir, proofs_dir=proofs_dir, top=min(top, 160)), ["PROOF_CORE_V3.md", "PROOF_CORE_V3.json"], env="ALISX_PROOF_CORE_V3")
    append_stage("memory_v3", lambda: __import__("alisx.nexus.memory_v3", fromlist=["run_memory_v3"]).run_memory_v3(input_dir=heavy_input_dir, reports_dir=reports_dir, top=min(top * 4, 800)), ["MEMORY_V3.md", "MEMORY_V3.json", "TARGET_MEMORY.sqlite"], env="ALISX_MEMORY_V3")
    append_stage("evaluation_dashboard", lambda: __import__("alisx.nexus.evaluation", fromlist=["run_evaluation_dashboard"]).run_evaluation_dashboard(input_dir=heavy_input_dir, reports_dir=reports_dir, top=min(top * 4, 800)), ["EVALUATION_DASHBOARD.md", "EVALUATION_DASHBOARD.json"], env="ALISX_EVALUATION_DASHBOARD")
    append_stage("root_cause_engine", lambda: __import__("alisx.nexus.root_cause_engine", fromlist=["run_root_cause_engine"]).run_root_cause_engine(reports_dir=reports_dir, proofs_dir=proofs_dir), ["ROOT_CAUSE_ENGINE.md", "ROOT_CAUSE_ENGINE.json"], env="ALISX_ROOT_CAUSE_ENGINE")

    append_stage("strategic_memory", lambda: __import__("alisx.nexus.strategic_memory", fromlist=["run_strategic_memory"]).run_strategic_memory(reports_dir=reports_dir), ["STRATEGIC_MEMORY.md", "STRATEGIC_MEMORY.json"], env="ALISX_STRATEGIC_MEMORY")
    append_stage("noise_control", lambda: __import__("alisx.nexus.noise_control", fromlist=["run_noise_control"]).run_noise_control(reports_dir=reports_dir), ["NOISE_CONTROL.md", "NOISE_CONTROL.json"], env="ALISX_NOISE_CONTROL")
    append_stage("unified_memory_post", lambda: __import__("alisx.nexus.unified_memory", fromlist=["run_unified_memory"]).run_unified_memory(input_dir=input_dir, reports_dir=reports_dir), ["UNIFIED_MEMORY.md", "UNIFIED_MEMORY.json"])
    append_stage("pipeline_audit_post", lambda: __import__("alisx.nexus.pipeline_auditor", fromlist=["run_pipeline_auditor"]).run_pipeline_auditor(input_dir=input_dir, reports_dir=reports_dir), ["PIPELINE_AUDIT.md", "PIPELINE_AUDIT.json"], env="ALISX_PIPELINE_AUDITOR")
    append_stage("control_brain_post", lambda: __import__("alisx.nexus.control_brain", fromlist=["run_control_brain"]).run_control_brain(input_dir=input_dir, reports_dir=reports_dir, proofs_dir=proofs_dir, phase="post"), ["CONTROL_BRAIN.md", "CONTROL_BRAIN.json"], env="ALISX_CONTROL_BRAIN")

    append_stage("module_effectiveness", lambda: __import__("alisx.nexus.module_effectiveness", fromlist=["build_module_effectiveness"]).build_module_effectiveness(input_dir=input_dir, reports_dir=reports_dir, proofs_dir=proofs_dir), ["MODULE_EFFECTIVENESS.md", "MODULE_EFFECTIVENESS.json"])
    append_stage("final_operator_summary", lambda: __import__("alisx.nexus.proof_summarizer", fromlist=["build_final_proof_summary"]).build_final_proof_summary(reports_dir=reports_dir, proofs_dir=proofs_dir), ["FINAL_OPERATOR_SUMMARY.md", "FINAL_OPERATOR_SUMMARY.json"])
    append_stage("super_operator_brief", lambda: __import__("alisx.nexus.super_operator", fromlist=["build_super_operator_brief"]).build_super_operator_brief(reports_dir=reports_dir, proofs_dir=proofs_dir), ["SUPER_OPERATOR_BRIEF.md", "SUPER_OPERATOR_BRIEF.json"])
    append_stage("production_readiness_final", lambda: __import__("alisx.nexus.production_readiness", fromlist=["run_production_readiness"]).run_production_readiness(reports_dir=reports_dir, proofs_dir=proofs_dir), ["PRODUCTION_READINESS.md", "PRODUCTION_READINESS.json"], env="ALISX_PRODUCTION_READINESS")
    append_stage("post_capture_quality_gate", lambda: __import__("alisx.nexus.post_capture_quality_gate", fromlist=["run_post_capture_quality_gate"]).run_post_capture_quality_gate(reports_dir=reports_dir, proofs_dir=proofs_dir), ["POST_CAPTURE_QUALITY_GATE.md", "POST_CAPTURE_QUALITY_GATE.json"], env="ALISX_POST_CAPTURE_QUALITY_GATE")
    append_stage("async_browser_stability_post", lambda: __import__("alisx.nexus.async_browser_stability", fromlist=["run_async_browser_stability"]).run_async_browser_stability(reports_dir=reports_dir, proofs_dir=proofs_dir), ["ASYNC_BROWSER_STABILITY.md", "ASYNC_BROWSER_STABILITY.json"], env="ALISX_ASYNC_BROWSER_STABILITY")
    append_stage("organism_manifest", lambda: __import__("alisx.nexus.organism_manifest", fromlist=["run_organism_manifest"]).run_organism_manifest(reports_dir=reports_dir, proofs_dir=proofs_dir), ["ORGANISM_MANIFEST.md", "ORGANISM_MANIFEST.json"], env="ALISX_ORGANISM_MANIFEST")
    append_stage("nervous_system_integrity", lambda: __import__("alisx.nexus.nervous_system_integrity", fromlist=["run_nervous_system_integrity"]).run_nervous_system_integrity(reports_dir=reports_dir, proofs_dir=proofs_dir), ["NERVOUS_SYSTEM_INTEGRITY.md", "NERVOUS_SYSTEM_INTEGRITY.json"], env="ALISX_NERVOUS_SYSTEM_INTEGRITY")

    if run_ui is None:
        run_ui = _enabled("ALISX_FULL_AUTO_UI", False)
    if run_ui:
        append_stage("ui_automation", lambda: __import__("alisx.nexus.ui_automation", fromlist=["run_ui_automation"]).run_ui_automation(input_dir=input_dir, reports_dir=reports_dir, attacker_cdp=attacker_cdp, victim_cdp=victim_cdp, level=ui_level, max_actions=ui_max_actions), ["UI_AUTOMATION_REPORT.md", "UI_AUTOMATION_REPORT.json"])

    append_stage("release_gate_post", lambda: __import__("alisx.nexus.release_gate", fromlist=["run_release_gate"]).run_release_gate(input_dir=input_dir, reports_dir=reports_dir, proofs_dir=proofs_dir, phase="post_golden"), ["RELEASE_GATE.md", "RELEASE_GATE.json"])

    finished = time.time()
    result = FullAutoResult(started, finished, str(input_dir), str(reports_dir), str(proofs_dir), stages)
    _write_full_auto_report(result, reports_dir)
    _write_pipeline_health(result, reports_dir, proofs_dir)
    _write_golden_manifest(reports_dir, stages)
    print(f"[ALIS][golden_pipeline] stages={len(stages)} {short_summary({'duration_sec': result.duration_sec})}", flush=True)
    return result

# --- Stage 8 final truth contract helpers ---
def build_stage_truth_table(stage_outputs: dict[str, object] | list[object]) -> dict[str, object]:
    """Build a counter table after each major stage.

    The table is deliberately small and stable: every stage reports count,
    evidence refs, and whether execution results are visible.  Final stages can
    stop on this rather than silently continuing with an empty proof set.
    """
    if isinstance(stage_outputs, list):
        pairs=[(getattr(x,'name',f'stage_{i}'), getattr(x,'items',x)) for i,x in enumerate(stage_outputs,1)]
    else:
        pairs=list(stage_outputs.items())
    rows=[]; prev=None; mismatch=0; final_sees_execution=True
    for name,data in pairs:
        if isinstance(data,dict):
            raw=data.get('rows') or data.get('results') or data.get('items') or data.get('execution_results') or data
        else: raw=data
        count=len(raw) if isinstance(raw,list) else (1 if raw else 0)
        refs=0
        seq=raw if isinstance(raw,list) else ([raw] if isinstance(raw,dict) else [])
        for r in seq:
            if isinstance(r,dict): refs += len(r.get('evidence_refs') or r.get('refs') or [])
        if prev is not None and name.lower().startswith('final') and count and prev==0: mismatch+=1
        if name.lower().startswith('final') and isinstance(data,dict) and data.get('requires_execution_results') and not data.get('execution_results_visible'):
            final_sees_execution=False; mismatch+=1
        rows.append({'stage':name,'count':count,'evidence_refs':refs})
        prev=count
    return {'rows':rows,'stage_truth_mismatch':mismatch,'final_sees_execution_results':final_sees_execution,'stop':not final_sees_execution}

def validate_stage_contracts(stage_outputs: dict[str, object]) -> dict[str, object]:
    table=build_stage_truth_table(stage_outputs)
    if table.get('stop'):
        table['reason']='final stage cannot see execution results'
    else:
        table['reason']='stage contracts visible'
    return table
