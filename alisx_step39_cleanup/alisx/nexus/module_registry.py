from __future__ import annotations

import inspect
import json
import os
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable


@dataclass(frozen=True)
class ModuleSpec:
    """One passport for one ALIS subsystem.

    The registry is intentionally descriptive: it does not execute offensive logic.
    It gives the control brain one source of truth for stage ownership, duplicates,
    dependencies and expected artifacts.
    """

    name: str
    role: str
    module_path: str
    entrypoint: str
    stage: str
    priority: int = 50
    inputs: tuple[str, ...] = ()
    outputs: tuple[str, ...] = ()
    reports: tuple[str, ...] = ()
    replaces: tuple[str, ...] = ()
    depends_on: tuple[str, ...] = ()
    singleton_group: str | None = None
    enabled_env: str | None = None
    notes: str = ""


# Canonical map: one owner per function. Older/experimental modules stay visible
# as aliases or secondary specialists, but the control brain can now avoid treating
# every orchestrator as an equal "main brain".
CANONICAL_MODULES: tuple[ModuleSpec, ...] = (
    ModuleSpec("golden_pipeline", "pipeline", "alisx.nexus.golden_pipeline", "run_golden_pipeline", "control", 120,
               inputs=("captured_requests", "registry", "memory"), outputs=("full_auto_result", "golden_manifest"),
               reports=("GOLDEN_PIPELINE.json", "GOLDEN_PIPELINE.md", "FULL_AUTO_SUMMARY.json", "FULL_AUTO_SUMMARY.md"),
               singleton_group="golden_pipeline", enabled_env="ALISX_GOLDEN_PIPELINE",
               notes="Canonical de-duplicated full-auto spine. Legacy full_auto delegates here by default."),
    ModuleSpec("pipeline_auditor", "health", "alisx.nexus.pipeline_auditor", "run_pipeline_auditor", "intake", 100,
               outputs=("pipeline_audit",), reports=("PIPELINE_AUDIT.json", "PIPELINE_AUDIT.md"), singleton_group="health_auditor"),
    ModuleSpec("adaptive_noise_suppression", "capture_curator", "alisx.nexus.adaptive_noise_suppression", "run_adaptive_noise_suppression", "intake", 99,
               inputs=("raw_capture",), outputs=("filtered_input", "noise_profile"),
               reports=("ADAPTIVE_NOISE_SUPPRESSION.json", "ADAPTIVE_NOISE_SUPPRESSION.md"), singleton_group="noise_prefilter", enabled_env="ALISX_ADAPTIVE_NOISE_SUPPRESSION",
               notes="Creates a curated input copy for heavy stages; raw capture remains evidence source of truth."),
    ModuleSpec("release_gate", "quality_gate", "alisx.nexus.release_gate", "run_release_gate", "intake", 102,
               inputs=("project_structure", "captured_requests", "reports"), outputs=("release_gate_verdict",),
               reports=("RELEASE_GATE.json", "RELEASE_GATE.md"), singleton_group="release_gate",
               notes="Deterministic architecture/run preflight used before capture and after golden pipeline."),
    ModuleSpec("living_context", "context", "alisx.nexus.living_context", "run_living_context", "intake", 98,
               inputs=("pipeline_audit",), outputs=("living_context",), reports=("LIVING_CONTEXT.json", "LIVING_CONTEXT.md"), singleton_group="run_context"),
    ModuleSpec("target_intelligence", "context", "alisx.nexus.target_intelligence", "run_target_intelligence", "intake", 86,
               outputs=("target_profile",), reports=("TARGET_INTELLIGENCE.json", "TARGET_INTELLIGENCE.md")),
    ModuleSpec("recon_surface_mapping", "surface_mapping", "alisx.nexus.recon", "run_recon_surface_mapping", "plan", 104,
               inputs=("captured_requests", "browser_runtime", "graphql_operation_inventory", "websocket_engine", "target_intelligence", "memory_v3"), outputs=("surface_assets", "subdomains", "api_versions", "graphql_surface", "websocket_surface"),
               reports=("RECON_SURFACE.json", "RECON_SURFACE.md"), singleton_group="surface_mapping", enabled_env="ALISX_RECON_SURFACE",
               notes="Canonical passive recon/surface inventory. Does not execute live scans; Threat Graph and Prioritization consume SurfaceAsset records."),
    ModuleSpec("account_state_matrix", "context", "alisx.nexus.account_state_matrix", "run_account_state_matrix", "intake", 84,
               outputs=("account_state",), reports=("ACCOUNT_STATE_MATRIX.json", "ACCOUNT_STATE_MATRIX.md")),
    ModuleSpec("identity_lab", "identity_lab", "alisx.nexus.identity_lab", "run_identity_lab", "plan", 98,
               inputs=("captured_requests", "account_state", "sessions"), outputs=("actor_profiles", "session_store", "role_catalog", "permission_matrix", "actor_switch_plans"),
               reports=("IDENTITY_LAB.json", "IDENTITY_LAB.md"), singleton_group="identity_lab", enabled_env="ALISX_IDENTITY_LAB",
               notes="Canonical multi-account lab. Owns actor_id/role/session/tenant/workspace/email/billing context consumed by workflow, mutation, executor, replay and proof layers."),
    ModuleSpec("object_tracker", "object_tracker", "alisx.nexus.object_tracker", "run_object_tracker", "plan", 99,
               inputs=("captured_requests", "identity_lab"), outputs=("tracked_objects", "ownership_links", "visibility_matrix", "lifecycle_events"),
               reports=("OBJECT_TRACKER.json", "OBJECT_TRACKER.md"), singleton_group="object_tracker", enabled_env="ALISX_OBJECT_TRACKER",
               notes="Canonical object ownership/lifecycle inventory. Owns object_id -> type -> owner -> tenant -> visibility -> lifecycle for workflow, mutation, graph, prioritization, replay and proof consumers."),
    ModuleSpec("empty_account_strategist", "planner", "alisx.nexus.empty_account_strategist", "run_empty_account_strategist", "plan", 97,
               inputs=("captured_requests", "living_context"), outputs=("empty_account_surfaces", "empty_account_tasks"),
               reports=("EMPTY_ACCOUNT_STRATEGY.json", "EMPTY_ACCOUNT_STRATEGY.md"), singleton_group="empty_account_strategy", enabled_env="ALISX_EMPTY_ACCOUNT_STRATEGIST",
               notes="Treats empty/pre-KYC accounts as a primary boundary surface instead of low-signal mode."),
    ModuleSpec("state_graph_engine", "state_model", "alisx.nexus.state_graph_engine", "run_state_graph_engine", "plan", 99,
               inputs=("captured_requests", "empty_account_surfaces", "account_state"), outputs=("state_nodes", "state_transitions", "boundary_opportunities"),
               reports=("STATE_GRAPH_ENGINE.json", "STATE_GRAPH_ENGINE.md"), singleton_group="state_graph", enabled_env="ALISX_STATE_GRAPH_ENGINE",
               notes="Canonical state-transition model for empty and full account surfaces."),
    ModuleSpec("workflow_state_machine", "workflow_model", "alisx.nexus.workflow", "run_workflow_state_machine", "plan", 100,
               inputs=("captured_requests", "state_graph", "account_state", "identity_lab", "object_tracker"), outputs=("workflow_states", "workflow_actions", "workflow_sessions", "workflow_scenario_steps", "state_snapshots", "workflow_transitions", "role_matrix", "broken_transition_findings"),
               reports=("WORKFLOW_STATE_MACHINE.json", "WORKFLOW_STATE_MACHINE.md"), singleton_group="workflow_state_machine", enabled_env="ALISX_WORKFLOW_STATE_MACHINE",
               notes="Canonical workflow/state-machine and Workflow Capture v2 layer. Owns ordered actions, sessions, before/after snapshots, scenario steps, prerequisites, role matrix, multi-account comparison and broken-transition candidates."),
    ModuleSpec("capability_graph", "capability_model", "alisx.nexus.capability_graph", "run_capability_graph", "plan", 99,
               inputs=("captured_requests", "state_graph"), outputs=("capabilities", "capability_edges", "capability_gaps"),
               reports=("CAPABILITY_GRAPH.json", "CAPABILITY_GRAPH.md"), singleton_group="capability_graph", enabled_env="ALISX_CAPABILITY_GRAPH",
               notes="Maps current and gated capabilities so small signals can escalate to the highest safe boundary."),
    ModuleSpec("micro_signal_hunter", "micro_signal", "alisx.nexus.micro_signal_hunter", "run_micro_signal_hunter", "plan", 100,
               inputs=("captured_requests", "state_graph", "capability_graph", "semantic_cortex"), outputs=("micro_signals", "direction_seeds"),
               reports=("MICRO_SIGNAL_HUNTER.json", "MICRO_SIGNAL_HUNTER.md"), singleton_group="micro_signal_hunter", enabled_env="ALISX_MICRO_SIGNAL_HUNTER",
               notes="Universal tiny-signal collector. If no obvious bug exists, it preserves weak crumbs for step-by-step escalation."),
    ModuleSpec("top3_direction_engine", "direction_selector", "alisx.nexus.top3_direction_engine", "run_top3_direction_engine", "plan", 101,
               inputs=("micro_signals", "state_graph", "capability_graph"), outputs=("top3_directions", "fallback_micro_escalation"),
               reports=("TOP3_DIRECTION_ENGINE.json", "TOP3_DIRECTION_ENGINE.md"), singleton_group="top3_direction_engine", enabled_env="ALISX_TOP3_DIRECTION_ENGINE",
               notes="Compresses universal hunt into three bounded directions and falls back to smaller signals instead of ending the run."),
    ModuleSpec("differential_engine", "differential", "alisx.nexus.differential", "run_differential_engine", "plan", 102,
               inputs=("captured_requests", "micro_signals", "state_graph", "capability_graph"), outputs=("response_fingerprints", "differential_findings", "ranked_micro_deltas"),
               reports=("DIFFERENTIAL_ENGINE.json", "DIFFERENTIAL_ENGINE.md"), singleton_group="differential_engine", enabled_env="ALISX_DIFFERENTIAL_ENGINE",
               notes="Canonical response fingerprint and micro-differential layer. Owns body/header/cookie/timing/cache/side-effect diffing so other modules consume one source of truth."),
    ModuleSpec("mutation_engine", "mutation_planner", "alisx.nexus.mutation", "run_mutation_engine", "plan", 103,
               inputs=("captured_requests", "identity_lab", "object_tracker", "workflow_state_machine", "differential_findings"), outputs=("mutation_targets", "mutation_candidates", "mutation_budget", "concurrency_plans"),
               reports=("MUTATION_ENGINE.json", "MUTATION_ENGINE.md"), singleton_group="mutation_engine", enabled_env="ALISX_MUTATION_ENGINE",
               notes="Canonical plan-only mutation layer. Owns parameter, structure, sequence, header, timing and concurrency planning; execution remains in guarded proof/replay layers."),
    ModuleSpec("browser_runtime", "browser_runtime", "alisx.nexus.browser_runtime", "run_browser_runtime_instrumentation", "plan", 104,
               inputs=("captured_requests", "browser_runtime_snapshots", "frontend_scripts"),
               outputs=("hidden_api_endpoints", "websocket_workflows", "postmessage_trust_edges", "storage_diffs", "dom_xss_signals", "csp_findings", "frontend_routes", "frontend_auth_checks", "service_worker_signals", "source_map_signals"),
               reports=("BROWSER_RUNTIME.json", "BROWSER_RUNTIME.md", "BROWSER_RUNTIME_HOOK.js", "BROWSER_RUNTIME_PRELOAD.js"), singleton_group="browser_runtime", enabled_env="ALISX_BROWSER_RUNTIME",
               notes="Canonical passive frontend runtime instrumentation layer. Owns fetch/XHR/WebSocket/postMessage/storage/DOM/CSP/routes/source-map/auth-check analysis; browser execution remains in guarded Playwright modules."),
    ModuleSpec("threat_graph", "threat_graph", "alisx.nexus.graph", "run_threat_graph", "plan", 105,
               inputs=("captured_requests", "recon_surface", "identity_lab", "object_tracker", "workflow_state_machine", "mutation_candidates", "differential_findings", "browser_runtime", "graphql_engine", "websocket_engine", "proof_core_v3"),
               outputs=("asset_service_endpoint_graph", "trust_boundaries", "risk_paths", "graph_queries"),
               reports=("THREAT_GRAPH.json", "THREAT_GRAPH.md", "THREAT_GRAPH.sqlite"), singleton_group="threat_graph", enabled_env="ALISX_THREAT_GRAPH",
               notes="Canonical threat graph layer consuming RECON_SURFACE and linking asset → service → endpoint → object → role/session → trust boundary → mutation/finding/evidence. Earlier state/capability graphs feed this model but do not replace it."),
    ModuleSpec("prioritization_engine", "target_prioritization", "alisx.nexus.prioritization", "run_prioritization_engine", "plan", 106,
               inputs=("threat_graph", "identity_lab", "object_tracker", "workflow_state_machine", "mutation_candidates", "differential_findings", "browser_runtime", "graphql_engine", "websocket_engine", "proof_core_v3", "noise_profile", "memory"),
               outputs=("priority_decisions", "priority_budget", "hit_first_targets"),
               reports=("PRIORITIZATION_ENGINE.json", "PRIORITIZATION_ENGINE.md"), singleton_group="target_prioritization", enabled_env="ALISX_PRIORITIZATION_ENGINE",
               notes="Canonical endpoint/surface ranking layer. Owns auth/object/role-boundary/rarity/impact/history/noise/replay-instability scoring and budget hints; execution priority planner remains for already-approved proof tasks."),
    ModuleSpec("state_violation_engine", "state_violation", "alisx.nexus.state_violation", "run_state_violation_engine", "plan", 106,
               inputs=("workflow_state_machine", "object_tracker", "identity_lab", "mutation_candidates", "guarded_execution_results"),
               outputs=("state_violation_findings", "forbidden_transition_plans", "business_logic_state_rules"),
               reports=("STATE_VIOLATIONS.json", "STATE_VIOLATIONS.md"), singleton_group="state_violation", enabled_env="ALISX_STATE_VIOLATION",
               notes="Canonical passive impossible-state/business-logic rule engine. Consumes workflow/object/identity/mutation/executor; Proof Core v3 confirms."),
    ModuleSpec("guarded_executor", "guarded_execution", "alisx.nexus.executor", "run_guarded_executor", "execute", 107,
               inputs=("mutation_candidates", "priority_decisions", "identity_lab", "object_tracker", "workflow_state_machine", "scope_policy", "budget_policy"),
               outputs=("guarded_execution_results", "approved_dry_runs", "blocked_execution_plans", "live_execution_observations"),
               reports=("EXECUTION_RESULTS.json", "EXECUTION_RESULTS.md"), singleton_group="guarded_execution", enabled_env="ALISX_GUARDED_EXECUTOR",
               notes="Canonical MutationPlan → GuardedExecutionResult bridge. Enforces scope, method, budget, replay-approval and destructive-action guards before any request can be sent; legacy executor remains compatibility only."),
    ModuleSpec("replay_harness", "replay_repeatability", "alisx.nexus.replay", "run_replay_harness", "proof", 108,
               inputs=("guarded_execution_results", "differential_findings", "mutation_candidates", "identity_lab", "object_tracker", "workflow_state_machine"),
               outputs=("replay_cases", "replay_stability_signals", "replay_proofs", "pending_live_replay"),
               reports=("REPLAY_HARNESS.json", "REPLAY_HARNESS.md"), singleton_group="replay_harness", enabled_env="ALISX_REPLAY_HARNESS",
               notes="Canonical repeatability gate. Requires baseline → mutation → baseline-repeat → mutation-repeat → cross-account check before proof_v3 can trust execution evidence; deterministic/legacy replay modules remain evidence producers only."),
    ModuleSpec("live_replay_core", "mandatory_replay_layer", "alisx.nexus.live_replay_core", "run_live_replay_core", "proof", 108,
               inputs=("guarded_execution_results", "route_memory_replay", "identity_lab", "object_tracker"), outputs=("live_attacker_victim_replay", "replay_validation_evidence"),
               reports=("LIVE_REPLAY_CORE.json", "LIVE_REPLAY_CORE.md"), singleton_group="live_replay_core", enabled_env="ALISX_LIVE_REPLAY_CORE",
               notes="Mandatory evidence replay layer. Provides attacker/victim live replay material for proof_core_v3; it cannot emit final decisions."),
    ModuleSpec("hypothesis_intuition_engine", "intuition", "alisx.nexus.hypothesis_intuition_engine", "run_hypothesis_intuition_engine", "plan", 104,
               inputs=("micro_signals", "top3_directions", "state_graph", "capability_graph", "graphql_inventory", "lineage", "replay"), outputs=("data_grounded_hypotheses", "safe_check_plans", "adaptive_fallbacks"),
               reports=("HYPOTHESIS_INTUITION_ENGINE.json", "HYPOTHESIS_INTUITION_ENGINE.md"), singleton_group="hypothesis_intuition_engine", enabled_env="ALISX_HYPOTHESIS_INTUITION_ENGINE",
               notes="Builds non-standard but data-grounded hypotheses. Rejects single-anchor fantasy."),
    ModuleSpec("adaptive_strategy_engine", "adaptive_strategy", "alisx.nexus.adaptive_strategy_engine", "run_adaptive_strategy_engine", "plan", 105,
               inputs=("intuition_hypotheses", "replay_stability", "top3_directions", "converged_threads"), outputs=("adaptive_strategy_paths", "route_mutations"),
               reports=("ADAPTIVE_STRATEGY_ENGINE.json", "ADAPTIVE_STRATEGY_ENGINE.md"), singleton_group="adaptive_strategy_engine", enabled_env="ALISX_ADAPTIVE_STRATEGY_ENGINE",
               notes="Changes strategy when a path stalls: pivot surface, then return to the primary hypothesis with stronger context."),
    ModuleSpec("offensive_curiosity_scorer", "hypothesis_generator", "alisx.nexus.offensive_curiosity_scorer", "run_offensive_curiosity_scorer", "plan", 104,
               inputs=("intuition_hypotheses", "adaptive_strategies", "paired_capture", "proof_convergence"), outputs=("curiosity_targets",),
               reports=("OFFENSIVE_CURIOSITY_SCORER.json", "OFFENSIVE_CURIOSITY_SCORER.md"), singleton_group="offensive_curiosity_scorer", enabled_env="ALISX_OFFENSIVE_CURIOSITY_SCORER",
               notes="Hypothesis generator only. Forbidden as execution or final-decision source; canonical alisx.decisions.DecisionEngine owns verdicts."),
    ModuleSpec("proof_promotion_engine", "proof_promotion", "alisx.nexus.proof_promotion_engine", "run_proof_promotion_engine", "proof", 103,
               inputs=("micro_signals", "top3_directions", "state_graph", "capability_graph", "ownership_candidates"), outputs=("promoted_proof_threads", "deterministic_proof_threads"),
               reports=("PROOF_PROMOTION_ENGINE.json", "PROOF_PROMOTION_ENGINE.md", "DETERMINISTIC_PROOF_THREADS.json"), singleton_group="proof_promotion", enabled_env="ALISX_PROOF_PROMOTION_ENGINE",
               notes="Hands layer: promotes reasoning into deterministic bounded proof threads."),
    ModuleSpec("proof_thread_strengthener", "hands_hardening", "alisx.nexus.proof_thread_strengthener", "run_proof_thread_strengthener", "proof", 104,
               inputs=("deterministic_proof_threads", "state_graph", "capability_graph", "ownership_candidates"), outputs=("elite_proof_threads", "hands_strength_audit", "bounded_hands_manifest"),
               reports=("PROOF_THREAD_STRENGTHENER.json", "PROOF_THREAD_STRENGTHENER.md", "ELITE_PROOF_THREADS.json", "HANDS_STRENGTH_AUDIT.json", "BOUNDED_HANDS_MANIFEST.json"), singleton_group="hands_hardening", enabled_env="ALISX_PROOF_THREAD_STRENGTHENER",
               notes="Hardens promoted proof threads into stricter proof contracts so the hands can carry cortex reasoning."),
    ModuleSpec("ownership_precision_filter", "proof_precision", "alisx.nexus.ownership_precision_filter", "run_ownership_precision_filter", "proof", 105,
               inputs=("ownership_proofs", "elite_proof_threads", "boundary_ladder"), outputs=("precision_rows", "deduped_ownership_candidates"),
               reports=("OWNERSHIP_PRECISION_FILTER.json", "OWNERSHIP_PRECISION_FILTER.md"), singleton_group="ownership_precision", enabled_env="ALISX_OWNERSHIP_PRECISION_FILTER",
               notes="Strict ownership noise reducer before proof convergence."),
    ModuleSpec("deterministic_replay_core", "mandatory_replay_layer", "alisx.nexus.deterministic_replay_core", "run_deterministic_replay_core", "proof", 106,
               inputs=("replay_reports", "hunter_results", "elite_proof_threads"), outputs=("replay_stability_signals",),
               reports=("DETERMINISTIC_REPLAY_CORE.json", "DETERMINISTIC_REPLAY_CORE.md"), singleton_group="deterministic_replay_core", enabled_env="ALISX_DETERMINISTIC_REPLAY_CORE",
               notes="Scores replay stability without sending traffic; proofs converge only on stable routes."),
    ModuleSpec("proof_convergence_engine", "evidence_adapter", "alisx.nexus.proof_convergence_engine", "run_proof_convergence_engine", "proof", 107,
               inputs=("elite_proof_threads", "ownership_precision", "replay_stability", "execution_plan"), outputs=("converged_proof_threads", "bounded_proof_threads"),
               reports=("PROOF_CONVERGENCE_ENGINE.json", "PROOF_CONVERGENCE_ENGINE.md", "CONVERGED_PROOF_THREADS.json", "BOUNDED_PROOF_THREADS.json"), singleton_group="proof_convergence", enabled_env="ALISX_PROOF_CONVERGENCE_ENGINE",
               notes="Evidence adapter only. It may converge proof threads, but cannot emit final CONFIRMED; canonical alisx.decisions.DecisionEngine owns verdicts."),
    ModuleSpec("execution_priority_planner", "execution_planner", "alisx.nexus.execution_priority_planner", "run_execution_priority_planner", "execute", 105,
               inputs=("elite_proof_threads", "deterministic_proof_threads"), outputs=("execution_priority_plan", "promoted_execution_tasks"),
               reports=("EXECUTION_PRIORITY_PLAN.json", "EXECUTION_PRIORITY_PLAN.md", "PROMOTED_EXECUTION_TASKS.json"), singleton_group="execution_priority", enabled_env="ALISX_EXECUTION_PRIORITY_PLANNER",
               notes="Converts elite/promoted proof threads into bounded role-aware steps before TaskRunner."),
    ModuleSpec("nexus_build", "model", "alisx.core.nexus_pipeline", "NexusPipeline.run", "model", 100,
               inputs=("captured_requests",), outputs=("objects", "endpoints", "invariants", "hypotheses"),
               reports=("NEXUS_PLAN.md", "NEXUS_COVERAGE_DEBT.md", "NEXUS_EXHIBIT.md"), singleton_group="model_builder"),
    ModuleSpec("entity_warehouse", "memory", "alisx.nexus.entity_warehouse", "run_entity_warehouse", "model", 88,
               inputs=("captured_requests", "reports"), outputs=("entities",), reports=("ENTITY_WAREHOUSE.json", "ENTITY_WAREHOUSE.md"), singleton_group="entity_memory"),
    ModuleSpec("graphql_operation_inventory", "graphql_request_reconstruction", "alisx.nexus.graphql_operation_inventory", "run_graphql_inventory", "model", 80,
               inputs=("captured_requests",), outputs=("graphql_operations", "executable_request_envelopes"), reports=("GRAPHQL_OPERATION_INVENTORY.json", "GRAPHQL_OPERATION_INVENTORY.md"),
               notes="GraphQL inventory must preserve executable request envelopes for replay/verification, not just endpoint-level hints."),
    ModuleSpec("graphql_engine", "graphql_engine", "alisx.nexus.graphql_engine", "run_graphql_engine", "plan", 105,
               inputs=("captured_requests", "graphql_operation_inventory", "identity_lab", "object_tracker", "browser_runtime", "recon_surface_mapping"),
               outputs=("graphql_operations", "graphql_schema", "graphql_field_access_matrix", "graphql_variable_mutation_plans", "graphql_batch_plans", "graphql_mutation_candidates"),
               reports=("GRAPHQL_ENGINE.json", "GRAPHQL_ENGINE.md"), singleton_group="graphql_engine", enabled_env="ALISX_GRAPHQL_ENGINE",
               notes="Canonical GraphQL-specific engine. Owns operation → variables → fields → role access → object access analysis and emits guarded GraphQL mutation candidates from executable request envelopes; legacy graphql_smart/inventory remain parser/inventory helpers."),
    ModuleSpec("websocket_engine", "websocket_engine", "alisx.nexus.websocket_engine", "run_websocket_engine", "plan", 105,
               inputs=("browser_runtime", "recon_surface_mapping", "identity_lab", "object_tracker", "workflow_state_machine"),
               outputs=("websocket_message_schemas", "websocket_subscriptions", "websocket_replay_plans", "websocket_role_comparisons", "websocket_findings", "websocket_mutation_candidates"),
               reports=("WEBSOCKET_ENGINE.json", "WEBSOCKET_ENGINE.md"), singleton_group="websocket_engine", enabled_env="ALISX_WEBSOCKET_ENGINE",
               notes="Canonical WebSocket-specific engine. Owns message type → subscription → actor/object/state → guarded replay-plan analysis; browser_runtime only captures WebSocket events and recon only maps surfaces."),
    ModuleSpec("crumb_expander", "discovery", "alisx.nexus.crumb_expander", "run_crumb_expander", "model", 72,
               inputs=("captured_requests",), outputs=("discovery_tasks",), reports=("CRUMB_EXPANDER.json", "CRUMB_DISCOVERY_TASKS.json")),
    ModuleSpec("scenario_engine", "planner", "alisx.nexus.scenario_engine", "run_scenario_engine", "plan", 84,
               inputs=("endpoints", "entities"), outputs=("business_scenarios",), reports=("BUSINESS_SCENARIOS.json", "BUSINESS_SCENARIOS.md")),
    ModuleSpec("chain_builder", "planner", "alisx.nexus.chain_builder", "build_chains", "plan", 82,
               inputs=("hypotheses", "entities"), outputs=("chains",), reports=("CHAIN_BUILDER.json", "CHAIN_BUILDER.md")),
    ModuleSpec("logic_fusion", "hypothesis_generator", "alisx.nexus.logic_fusion", "build_logic_fusion", "plan", 86,
               inputs=("chains", "scenarios"), outputs=("logic_hypotheses",), reports=("LOGIC_FUSION.json", "LOGIC_FUSION.md"),
               notes="Hypothesis generator only; forbidden as a final decision source."),
    ModuleSpec("impact_chain_engine", "planner", "alisx.nexus.impact_chain_engine", "run_impact_chain_engine", "plan", 88,
               inputs=("logic_chains",), outputs=("impact_chains",), reports=("IMPACT_CHAINS.json", "IMPACT_CHAINS.md")),
    ModuleSpec("organism_architect", "task_queue", "alisx.nexus.organism_architect", "run_organism_architect", "plan", 96,
               inputs=("all_reports", "strategic_memory"), outputs=("organism_tasks",), reports=("ORGANISM_ARCHITECT.json", "ORGANISM_TASK_QUEUE.json", "ORGANISM_ARCHITECT.md"), singleton_group="task_architect"),
    ModuleSpec("semantic_cortex", "semantic", "alisx.nexus.ai_reasoning_orchestrator", "run_semantic_cortex", "plan", 98,
               inputs=("captured_requests", "reports", "unified_memory"), outputs=("semantic_map", "next_best_actions", "cortex_directives"),
               reports=("SEMANTIC_CORTEX.json", "SEMANTIC_CORTEX.md", "SEMANTIC_CORTEX_DIRECTIVES.json", "SEMANTIC_CORTEX_DIRECTIVES.md"),
               replaces=("ai_reasoning_orchestrator"), singleton_group="semantic_cortex", enabled_env="ALISX_SEMANTIC_CORTEX",
               notes="DeepSeek/local reasoning is the semantic cortex inside the control loop, not a separate advisor."),
    ModuleSpec("precision_hunter", "hypothesis_generator", "alisx.nexus.precision_hunter", "run_precision_hunter", "verify", 92,
               inputs=("hypotheses", "captured_requests"), outputs=("precision_hypotheses",), reports=("PRECISION_HUNTER.json", "PRECISION_HUNTER.md"),
               notes="Hypothesis generator only; not primary verifier and not a final decision source."),
    ModuleSpec("wide_hunter", "hypothesis_generator", "alisx.nexus.wide_hunter", "run_wide_hunter", "verify", 70,
               inputs=("hypotheses",), outputs=("wide_hypotheses",), reports=("WIDE_HUNTER_MATRIX.json", "WIDE_HUNTER_MATRIX.md"),
               notes="Hypothesis generator only; not primary verifier and not a final decision source."),
    ModuleSpec("active_verify", "verifier", "alisx.nexus.active_verify", "run_active_verify", "verify", 72,
               inputs=("hypotheses",), outputs=("verified_findings",), reports=("NEXUS_VERIFIED.json", "NEXUS_VERIFIED.md")),
    ModuleSpec("unified_executor", "unified_executor", "alisx.executor.unified_executor", "run_unified_executor", "execute", 108,
               inputs=("organism_tasks", "brain_approved_hands_queue", "active_hands", "brain_to_hands_router", "advanced_active_executors", "task_runner"), outputs=("bounded_execution_evidence", "task_results"),
               reports=("UNIFIED_EXECUTOR.json", "UNIFIED_EXECUTOR.md", "TASK_RUNNER.json", "TASK_RUNNER.md", "ACTIVE_HANDS.json", "BRAIN_TO_HANDS_ROUTER.json"), singleton_group="bounded_task_executor", enabled_env="ALISX_UNIFIED_EXECUTOR",
               notes="Canonical execution owner. Legacy nexus hands/routers are compat-only and must not compete as execution sources."),
    ModuleSpec("nexus_executor_legacy", "legacy_executor_compat", "alisx.nexus.legacy_executor", "run_nexus_executor", "execute", 70,
               inputs=("legacy_hypotheses", "legacy_tasks"), outputs=("legacy_auto_proofs",), reports=("NEXUS_AUTO_ATTACK.json", "NEXUS_AUTO_ATTACK.md"),
               notes="Compatibility-only legacy executor. New MutationPlan execution is owned by guarded_executor."),
    ModuleSpec("safe_confirmation_boundary", "boundary", "alisx.nexus.safe_confirmation_boundary", "run_safe_confirmation_boundary", "boundary", 100,
               inputs=("task_results", "proofs"), outputs=("boundary_threads",), reports=("SAFE_CONFIRMATION_BOUNDARY.json", "SAFE_CONFIRMATION_BOUNDARY.md"), singleton_group="safety_boundary"),
    ModuleSpec("boundary_ladder", "boundary", "alisx.nexus.boundary_ladder", "run_boundary_ladder", "boundary", 99,
               inputs=("ownership_candidates", "semantic_directives", "hunter_results"), outputs=("multi_step_safe_escalation_ladders",),
               reports=("BOUNDARY_LADDER.json", "BOUNDARY_LADDER.md"), singleton_group="boundary_ladder", enabled_env="ALISX_BOUNDARY_LADDER",
               notes="Promotes small signals into multi-step safe boundary ladders without crossing prohibited actions."),
    ModuleSpec("ownership_proof_engine", "evidence_adapter", "alisx.nexus.ownership_proof_engine", "run_ownership_proof_engine", "proof", 94,
               inputs=("task_results", "proofs"), outputs=("ownership_proof_hints",), reports=("OWNERSHIP_PROOF_ENGINE.json", "OWNERSHIP_PROOF_ENGINE.md"),
               notes="Evidence adapter only; ownership proof hints cannot become CONFIRMED until canonical alisx.decisions.DecisionEngine verdict."),
    ModuleSpec("true_confirmed_verifier", "legacy_evidence_adapter", "alisx.nexus.true_confirmed_verifier", "run_true_confirmed_verifier", "proof", 40,
               inputs=("ownership_proofs",), outputs=("legacy_verified_impact_hints",), reports=("TRUE_CONFIRMED_VERIFIER.json", "TRUE_CONFIRMED_VERIFIER.md"), enabled_env="ALISX_LEGACY_TRUE_CONFIRMED_VERIFIER",
               notes="Legacy compatibility adapter only. It is not a final verifier; canonical alisx.decisions.DecisionEngine owns final decisions."),
    ModuleSpec("proof_core_v3", "proof_contract_gate", "alisx.nexus.proof_v3", "run_proof_core_v3", "proof", 110,
               inputs=("baseline", "mutation_candidates", "guarded_execution_results", "differential_findings", "workflow_state_machine", "object_tracker", "state_violations", "ownership_proofs", "verified_impacts", "replay_stability"),
               outputs=("proof_contracts", "confirmed_contracts", "rejected_incomplete_contracts"),
               reports=("PROOF_CORE_V3.json", "PROOF_CORE_V3.md"), singleton_group="proof_contract_gate", enabled_env="ALISX_PROOF_CORE_V3",
               notes="Canonical internal DecisionEngine + VerifierEngines. Implements capture→model→probe planning→safety gate→execution→replay validation→evidence→final decision→report; legacy mini-verifiers only feed evidence hints."),
    ModuleSpec("memory_v3", "target_learning_memory", "alisx.nexus.memory_v3", "run_memory_v3", "memory", 105,
               inputs=("captured_requests", "differential_findings", "workflow_state_machine", "object_tracker", "mutation_candidates", "guarded_executor", "replay_harness", "threat_graph", "browser_runtime", "prioritization_engine", "proof_core_v3"),
               outputs=("endpoint_fingerprints", "response_patterns", "known_objects", "known_roles", "working_mutations", "rejected_findings", "confirmed_findings", "timing_profiles", "cache_profiles", "learning_signals", "learning_feedback", "adaptive_budget_directives"),
               reports=("MEMORY_V3.json", "MEMORY_V3.md", "MEMORY_FEEDBACK.json", "MEMORY_FEEDBACK.md", "TARGET_MEMORY.sqlite"), singleton_group="target_learning_memory", enabled_env="ALISX_MEMORY_V3",
               notes="Canonical continuous target memory/learning layer. Owns endpoint fingerprints, response patterns, object/role memory, mutation/finding history, regressions, learning rank and Learning Loop V2 feedback consumed by priority/mutation/noise/replay layers."),
    ModuleSpec("evaluation_dashboard", "evaluation_metrics", "alisx.nexus.evaluation", "run_evaluation_dashboard", "memory", 106,
               inputs=("captured_requests", "recon_surface", "threat_graph", "workflow_state_machine", "identity_lab", "object_tracker", "mutation_candidates", "guarded_execution_results", "replay_harness", "proof_core_v3", "memory_v3"),
               outputs=("coverage_metrics", "finding_metrics", "false_positive_pressure", "workflow_coverage", "role_coverage", "object_coverage", "mutation_success_rate", "replay_stability", "proof_completeness", "health_score"),
               reports=("EVALUATION_DASHBOARD.json", "EVALUATION_DASHBOARD.md"), singleton_group="evaluation_dashboard", enabled_env="ALISX_EVALUATION_DASHBOARD",
               notes="Canonical read-only effectiveness dashboard. Measures coverage, confirmed/rejected findings, false-positive pressure, role/object/workflow coverage, mutation success, replay stability and proof completeness; does not replace proof_v3 or memory_v3."),
    ModuleSpec("strategic_memory", "memory_summary", "alisx.nexus.strategic_memory", "run_strategic_memory", "memory", 96,
               inputs=("all_reports", "memory_v3"), outputs=("memory_signals",), reports=("STRATEGIC_MEMORY.json", "STRATEGIC_MEMORY.md"), singleton_group="strategic_memory",
               notes="Summary layer only. Target-learning history is owned by memory_v3."),
    ModuleSpec("unified_memory", "coverage_memory_summary", "alisx.nexus.unified_memory", "run_unified_memory", "memory", 100,
               inputs=("all_reports", "captured_requests", "memory_v3"), outputs=("coverage_map", "decisions"), reports=("UNIFIED_MEMORY.json", "UNIFIED_MEMORY.md"), singleton_group="coverage_memory",
               notes="Coverage summary layer only. Persistent target learning is owned by memory_v3."),
    ModuleSpec("organism_manifest", "organism_manifest", "alisx.nexus.organism_manifest", "run_organism_manifest", "control", 108,
               inputs=("golden_pipeline", "registry", "quality", "hands", "proof_convergence"), outputs=("authoritative_organism_manifest",),
               reports=("ORGANISM_MANIFEST.json", "ORGANISM_MANIFEST.md"), singleton_group="organism_manifest", enabled_env="ALISX_ORGANISM_MANIFEST",
               notes="Authoritative run manifest for nervous-system integrity checks."),
    ModuleSpec("post_capture_quality_gate", "quality_gate", "alisx.nexus.post_capture_quality_gate", "run_post_capture_quality_gate", "control", 108,
               inputs=("pipeline_audit", "full_auto_summary", "reports"), outputs=("post_capture_verdict",),
               reports=("POST_CAPTURE_QUALITY_GATE.json", "POST_CAPTURE_QUALITY_GATE.md"), singleton_group="post_capture_quality_gate", enabled_env="ALISX_POST_CAPTURE_QUALITY_GATE"),
    ModuleSpec("organism_action_gate", "action_gate", "alisx.nexus.organism_action_gate", "run_organism_action_gate", "control", 109,
               inputs=("control_brain", "unified_memory", "paired_capture_guard", "top3_directions", "intuition", "adaptive_strategy", "proof_convergence"), outputs=("stage_permissions", "bounded_action_contracts"),
               reports=("ORGANISM_ACTION_GATE.json", "ORGANISM_ACTION_GATE.md"), singleton_group="organism_action_gate", enabled_env="ALISX_ORGANISM_ACTION_GATE",
               notes="Central enforcement point: heavy hunters/executors require a nervous-system permission contract."),
    ModuleSpec("nervous_system_integrity", "organism_integrity", "alisx.nexus.nervous_system_integrity", "run_nervous_system_integrity", "control", 109,
               inputs=("golden_pipeline", "registry", "control_brain", "semantic_cortex", "memory", "hands"), outputs=("nervous_system_verdict",),
               reports=("NERVOUS_SYSTEM_INTEGRITY.json", "NERVOUS_SYSTEM_INTEGRITY.md"), singleton_group="nervous_system_integrity", enabled_env="ALISX_NERVOUS_SYSTEM_INTEGRITY",
               notes="Audits that ALIS remains one living system: one spine, one cortex, one memory loop and bounded hands."),
    ModuleSpec("control_brain", "control", "alisx.nexus.control_brain", "run_control_brain", "control", 110,
               inputs=("all_reports", "registry", "memory"), outputs=("run_decision", "next_actions"), reports=("CONTROL_BRAIN.json", "CONTROL_BRAIN.md"), singleton_group="control_brain"),
)

LEGACY_OR_EXPERIMENTAL = {
    "ai_orchestrator": "legacy_ai_planner_replaced_by:semantic_cortex",
    "ai_reasoning_orchestrator": "compatibility_alias_for:semantic_cortex",
    "six_cycle_orchestrator": "heavy_optional_cycle_not_main_control",
    "super_operator": "report_only_not_decision_source",
    "business_logic_director": "planner_specialist",
    "novice_triage": "hypothesis_generator_only_not_decision_source",
    "final_chain_synthesizer": "hypothesis_generator_only_not_decision_source",
    "task_runner": "implementation_component_wrapped_by_unified_executor",
    "active_hands": "implementation_component_wrapped_by_unified_executor",
    "brain_to_hands_router": "implementation_component_wrapped_by_unified_executor",
    "relentless_investigator": "closure_specialist",
}

STAGE_ORDER = ("intake", "model", "plan", "verify", "execute", "boundary", "proof", "memory", "control")


def get_registry() -> list[ModuleSpec]:
    return list(CANONICAL_MODULES)


def registry_by_name() -> dict[str, ModuleSpec]:
    return {m.name: m for m in CANONICAL_MODULES}


def expected_reports() -> dict[str, str]:
    out: dict[str, str] = {}
    for spec in CANONICAL_MODULES:
        for name in spec.reports:
            out[name] = spec.name
    return out


def canonical_groups() -> dict[str, list[str]]:
    groups: dict[str, list[str]] = {}
    for spec in CANONICAL_MODULES:
        key = spec.singleton_group or f"{spec.stage}:{spec.role}"
        groups.setdefault(key, []).append(spec.name)
    return groups


def inspect_project_modules(project_root: str | Path | None = None) -> dict[str, Any]:
    """Return static module-map and likely duplicate/legacy warnings."""
    root = Path(project_root or Path.cwd())
    nexus_dir = root / "alisx" / "nexus"
    py_files = sorted(nexus_dir.glob("*.py")) if nexus_dir.exists() else []
    canonical = registry_by_name()
    by_role: dict[str, list[str]] = {}
    orphan_modules: list[str] = []
    legacy_modules: dict[str, str] = {}
    run_functions: dict[str, list[str]] = {}
    for path in py_files:
        name = path.stem
        if name.startswith("__"):
            continue
        text = path.read_text(encoding="utf-8", errors="ignore")
        funcs = re.findall(r"^def\s+(run_[a-zA-Z0-9_]+|build_[a-zA-Z0-9_]+)\s*\(", text, flags=re.M)
        if funcs:
            run_functions[name] = funcs[:20]
        if name in LEGACY_OR_EXPERIMENTAL:
            legacy_modules[name] = LEGACY_OR_EXPERIMENTAL[name]
        known_implementation_files = {
            "core", "reporter", "header_sanitizer", "payload_generators", "request_template_store", "runtime_trace",
            "replay_doctor", "root_cause_engine", "production_readiness", "module_effectiveness", "noise_control", "state_graph_engine", "capability_graph",
            "replay_reliability", "stateful_impact_executor", "state_aware_chain_executor", "evidence_chain_executor",
            "final_chain_synthesizer", "finding_pursuit_engine", "focused_hunt_mode", "novice_triage", "guided_hunter",
            "ai_advisor", "ai_product_model", "ai_task_bridge", "autonomous_browser_explorer", "browser_agent",
            "browser_orchestration", "chain_module_router", "deep_scenario_library", "enterprise_scenario_pack",
            "feedback_loop", "graphql_smart", "high_order_business_logic", "live_replay_core", "live_session_refresh",
            "no_money_hunter", "route_memory_replay", "semantic_oracle", "state_restoration", "target_profile_packs",
            "account_state_builder", "adaptive_planner", "attack_catalog", "proof_hardening", "proof_summarizer",
            "full_auto", "executor", "ui_automation", "verifier", "module_registry", "unified_memory", "control_brain",
        }
        if name not in canonical and name not in known_implementation_files and name not in LEGACY_OR_EXPERIMENTAL:
            orphan_modules.append(name)
    for spec in CANONICAL_MODULES:
        by_role.setdefault(spec.role, []).append(spec.name)
    duplicate_groups = {k: v for k, v in by_role.items() if k in {"control", "health", "context", "memory", "task_queue"} and len(v) > 1}
    return {
        "canonical_count": len(CANONICAL_MODULES),
        "nexus_py_modules": len([p for p in py_files if not p.name.startswith("__")]),
        "stage_order": list(STAGE_ORDER),
        "canonical_modules": [asdict(m) for m in CANONICAL_MODULES],
        "singleton_groups": canonical_groups(),
        "legacy_or_experimental": legacy_modules,
        "orphan_modules": orphan_modules,
        "run_functions": run_functions,
        "duplicate_groups_to_review": duplicate_groups,
    }


def write_module_registry_report(reports_dir: str | Path = "data/reports", project_root: str | Path | None = None) -> dict[str, Any]:
    reports = Path(reports_dir); reports.mkdir(parents=True, exist_ok=True)
    data = inspect_project_modules(project_root)
    (reports / "MODULE_REGISTRY.json").write_text(json.dumps(data, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    lines = ["# ALIS X — Module Registry", "", "Canonical ownership map for the organism.", "", f"- canonical_modules: **{data['canonical_count']}**", f"- nexus_py_modules: **{data['nexus_py_modules']}**", "", "## Stage order"]
    lines += [f"- {x}" for x in data["stage_order"]]
    lines += ["", "## Canonical modules"]
    for row in data["canonical_modules"]:
        lines.append(f"- `{row['name']}` role={row['role']} stage={row['stage']} priority={row['priority']} reports={', '.join(row['reports']) or '-'}")
    lines += ["", "## Legacy / experimental modules"]
    if data["legacy_or_experimental"]:
        for k, v in sorted(data["legacy_or_experimental"].items()):
            lines.append(f"- `{k}` → {v}")
    else:
        lines.append("- none")
    lines += ["", "## Orphan modules"]
    lines += [f"- `{x}`" for x in data["orphan_modules"]] or ["- none"]
    (reports / "MODULE_REGISTRY.md").write_text("\n".join(lines), encoding="utf-8")
    return data
