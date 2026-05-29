from __future__ import annotations

import json
import os
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from alisx.core.nexus_pipeline import NexusPipeline
from alisx.core.env_policy import env_target_url, env_bool
from alisx.core.target_filter import filter_envelopes_to_target
from alisx.nexus.runtime_trace import trace_stage, short_summary


@dataclass
class StageResult:
    name: str
    status: str
    count: int = 0
    summary: dict[str, Any] = field(default_factory=dict)
    reports: list[str] = field(default_factory=list)
    error: str | None = None


@dataclass
class FullAutoResult:
    started_at: float
    finished_at: float
    input_dir: str
    reports_dir: str
    proofs_dir: str
    stages: list[StageResult]

    @property
    def duration_sec(self) -> float:
        return round(self.finished_at - self.started_at, 3)


def _counts(items: list[Any], attr: str = "verdict") -> dict[str, int]:
    out: dict[str, int] = {}
    for item in items or []:
        key = getattr(item, attr, None)
        if key is None and isinstance(item, dict):
            key = item.get(attr)
        key = str(key or "UNKNOWN")
        out[key] = out.get(key, 0) + 1
    return dict(sorted(out.items()))


def _stage(name: str, fn, reports: list[str] | None = None, reports_dir: str | Path = "data/reports") -> StageResult:
    try:
        with trace_stage(name, reports_dir):
            value = fn()
        if isinstance(value, tuple):
            items, extra = value
        else:
            items, extra = value, {}
        if items is None:
            count = int(extra.get("count", 0)) if isinstance(extra, dict) else 0
            summary = extra if isinstance(extra, dict) else {}
        elif isinstance(items, list):
            count = len(items)
            summary = _counts(items)
            if isinstance(extra, dict):
                summary.update(extra)
        else:
            count = int(getattr(items, "count", 0) or 0)
            summary = extra if isinstance(extra, dict) else {}
        print(f"[ALIS][stage:summary] {name} count={count} {short_summary(summary)}", flush=True)
        return StageResult(name=name, status="OK", count=count, summary=summary, reports=reports or [])
    except KeyboardInterrupt as exc:
        print(f"[ALIS][stage:interrupted] {name} operator_interrupt", flush=True)
        return StageResult(name=name, status="INTERRUPTED", error="KeyboardInterrupt: operator interrupted stage; partial reports should be used", reports=reports or [])
    except BaseException as exc:
        # Catch BaseException deliberately so Windows asyncio transport cleanup
        # and operator interrupts do not leave the pipeline without health/final
        # reports. SystemExit is re-raised to preserve CLI semantics.
        if isinstance(exc, SystemExit):
            raise
        return StageResult(name=name, status="ERROR", error=f"{type(exc).__name__}: {exc}", reports=reports or [])


def run_full_auto(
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
    """Run the complete safe automatic bug-bounty pipeline.

    This is the orchestration layer that glues the project together:
    NEXUS hypotheses -> active verify -> wide proof checks -> precision checks ->
    guided thinking -> logic fusion -> auto executor/proofs -> optional UI state explorer.

    It is intentionally validation-first and bounded by the existing safety gates.
    """
    if os.getenv("ALISX_GOLDEN_PIPELINE", "true").strip().lower() in {"1", "true", "yes", "on"}:
        from alisx.nexus.golden_pipeline import run_golden_pipeline
        return run_golden_pipeline(
            input_dir=input_dir,
            reports_dir=reports_dir,
            proofs_dir=proofs_dir,
            attacker_cdp=attacker_cdp,
            victim_cdp=victim_cdp,
            min_score=min_score,
            top=top,
            ui_level=ui_level,
            ui_max_actions=ui_max_actions,
            run_ui=run_ui,
        )

    input_dir = Path(input_dir)
    reports_dir = Path(reports_dir)
    proofs_dir = Path(proofs_dir)
    reports_dir.mkdir(parents=True, exist_ok=True)
    proofs_dir.mkdir(parents=True, exist_ok=True)
    started = time.time()
    stages: list[StageResult] = []

    def append_stage(name: str, fn, reports: list[str] | None = None) -> None:
        st = _stage(name, fn, reports, reports_dir=reports_dir)
        stages.append(st)
        # Persist progress after every stage. If a later module hangs or errors,
        # the operator still gets a truthful partial FULL_AUTO_SUMMARY and can
        # see exactly where the run stopped.
        partial = FullAutoResult(started, time.time(), str(input_dir), str(reports_dir), str(proofs_dir), stages)
        try:
            _write_full_auto_report(partial, reports_dir)
            _write_pipeline_health(partial, reports_dir, proofs_dir)
        except Exception:
            pass

    # IMPORTANT: the default post-Ctrl+C mode is session-preserve-first.
    # The first phase has already captured thousands of fresh browser-bound JSON
    # requests, cookies and headers. Modern SSO/SPA targets often show challenges
    # or break in-memory state when the bot forces page.goto()/refresh after the
    # operator stops capture. Therefore full-auto must analyze and attack the
    # saved capture first. Live browser refresh/recrawl is now an explicit fallback
    # only, controlled by ALISX_REFRESH_BEFORE_ATTACK=true.
    refresh_before_attack = os.getenv("ALISX_REFRESH_BEFORE_ATTACK", "false").strip().lower() in {"1", "true", "yes", "on"}
    live_refresh_enabled = os.getenv("ALISX_LIVE_SESSION_REFRESH", "false").strip().lower() in {"1", "true", "yes", "on"}
    if refresh_before_attack and live_refresh_enabled and (attacker_cdp or victim_cdp):
        from alisx.nexus.live_session_refresh import run_live_session_refresh
        append_stage(
            "live_session_refresh",
            lambda: ([], {
                "actions": len((res := run_live_session_refresh(input_dir=input_dir, reports_dir=reports_dir, attacker_cdp=attacker_cdp, victim_cdp=victim_cdp, keep_secrets=True)).actions),
                "attacker": res.capture_stats.get("attacker", 0),
                "victim": res.capture_stats.get("victim", 0),
                "skipped": res.capture_stats.get("skipped_out_of_scope", 0),
                "mode": "explicit_refresh_before_attack",
            }),
            ["LIVE_SESSION_REFRESH.md", "LIVE_SESSION_REFRESH.json"],
        )

    if os.getenv("ALISX_PIPELINE_AUDITOR", "true").strip().lower() in {"1", "true", "yes", "on"}:
        from alisx.nexus.pipeline_auditor import run_pipeline_auditor
        append_stage(
            "pipeline_audit_pre",
            lambda: ([], asdict(run_pipeline_auditor(input_dir=input_dir, reports_dir=reports_dir))),
            ["PIPELINE_AUDIT.md", "PIPELINE_AUDIT.json"],
        )

    if os.getenv("ALISX_CONTROL_BRAIN", "true").strip().lower() in {"1", "true", "yes", "on"}:
        from alisx.nexus.control_brain import run_control_brain
        append_stage(
            "control_brain_pre",
            lambda: ([], asdict(run_control_brain(input_dir=input_dir, reports_dir=reports_dir, proofs_dir=proofs_dir, phase="pre"))),
            ["CONTROL_BRAIN.md", "CONTROL_BRAIN.json", "UNIFIED_MEMORY.md", "MODULE_REGISTRY.md"],
        )

    # Central-brain gate: when capture is empty, first try the existing capture
    # subsystem's live target bootstrap if ALISX_TARGET_URL is set.
    # This keeps .env-only operation inside the normal pipeline instead of
    # creating a separate scanner/proof layer.  If bootstrap is disabled or
    # produces no envelopes, preserve the old NEED_CAPTURE stop behavior.
    if os.getenv("ALISX_STOP_ON_NO_CAPTURE", "true").strip().lower() in {"1", "true", "yes", "on"}:
        try:
            from alisx.core.loader import load_dir as _load_capture_dir
            target_env = env_target_url()
            current_capture = _load_capture_dir(input_dir)
            if target_env:
                current_capture = filter_envelopes_to_target(current_capture, target_env)
            if len(current_capture) == 0:
                bootstrap_enabled = env_bool("LIVE_TARGET_BOOTSTRAP", True)
                if target_env and bootstrap_enabled:
                    from alisx.capture.target_bootstrap import run_target_bootstrap_capture
                    append_stage(
                        "target_bootstrap_capture",
                        lambda: run_target_bootstrap_capture(input_dir=input_dir, reports_dir=reports_dir, target_url=target_env),
                        ["TARGET_BOOTSTRAP_CAPTURE.md", "TARGET_BOOTSTRAP_CAPTURE.json"],
                    )
                    current_capture = filter_envelopes_to_target(_load_capture_dir(input_dir), target_env)
                if len(current_capture) == 0:
                    append_stage(
                        "control_brain_stop_no_capture",
                        lambda: ([], {
                            "readiness": "NEED_CAPTURE",
                            "reason": "No captured requests for ALISX_TARGET_URL and target bootstrap produced no envelopes; stopped before model/hunter/executor stages.",
                            "next_action": "Set ALISX_TARGET_URL or run attach/capture with attacker and victim, then rerun full-auto.",
                        }),
                        ["CONTROL_BRAIN.md", "UNIFIED_MEMORY.md", "PIPELINE_AUDIT.md"],
                    )
                    finished = time.time()
                    result = FullAutoResult(started, finished, str(input_dir), str(reports_dir), str(proofs_dir), stages)
                    _write_full_auto_report(result, reports_dir)
                    _write_pipeline_health(result, reports_dir, proofs_dir)
                    return result
        except Exception as exc:
            append_stage(
                "target_bootstrap_capture_error",
                lambda: ([], {"readiness": "NEED_CAPTURE", "error": f"{type(exc).__name__}: {str(exc)[:300]}"}),
                ["TARGET_BOOTSTRAP_CAPTURE.md", "TARGET_BOOTSTRAP_CAPTURE.json"],
            )

    def nexus_stage():
        nx = NexusPipeline(input_dir, reports_dir).run(min_score)
        return None, {
            "requests": len(nx.state.requests),
            "objects": len(nx.objects),
            "endpoints": len(nx.endpoints),
            "invariants": len(nx.invariants),
            "hypotheses": len(nx.hypotheses),
            "coverage_debt": len(nx.coverage_debt),
        }

    append_stage("nexus_build", nexus_stage, ["NEXUS_PLAN.md", "NEXUS_COVERAGE_DEBT.md", "NEXUS_EXHIBIT.md"])

    if os.getenv("ALISX_CRUMB_EXPANDER", "true").strip().lower() in {"1", "true", "yes", "on"}:
        from alisx.nexus.crumb_expander import run_crumb_expander
        append_stage(
            "crumb_expander",
            lambda: ([], asdict(run_crumb_expander(input_dir=input_dir, reports_dir=reports_dir))),
            ["CRUMB_EXPANDER.md", "CRUMB_EXPANDER.json", "CRUMB_DISCOVERY_TASKS.json"],
        )

    if os.getenv("ALISX_GRAPHQL_OPERATION_INVENTORY", "true").strip().lower() in {"1", "true", "yes", "on"}:
        from alisx.nexus.graphql_operation_inventory import run_graphql_inventory
        append_stage(
            "graphql_operation_inventory",
            lambda: run_graphql_inventory(input_dir=input_dir, reports_dir=reports_dir, top=min(top * 2, 250)),
            ["GRAPHQL_OPERATION_INVENTORY.md", "GRAPHQL_OPERATION_INVENTORY.json"],
        )

    if os.getenv("ALISX_TARGET_INTELLIGENCE", "true").strip().lower() in {"1", "true", "yes", "on"}:
        from alisx.nexus.target_intelligence import run_target_intelligence
        append_stage(
            "target_intelligence",
            lambda: ([], asdict(run_target_intelligence(input_dir=input_dir, reports_dir=reports_dir))),
            ["TARGET_INTELLIGENCE.md", "TARGET_INTELLIGENCE.json"],
        )

    if os.getenv("ALISX_ACCOUNT_STATE_MATRIX", "true").strip().lower() in {"1", "true", "yes", "on"}:
        from alisx.nexus.account_state_matrix import run_account_state_matrix
        append_stage(
            "account_state_matrix",
            lambda: ([], asdict(run_account_state_matrix(input_dir=input_dir, reports_dir=reports_dir))),
            ["ACCOUNT_STATE_MATRIX.md", "ACCOUNT_STATE_MATRIX.json"],
        )

    if os.getenv("ALISX_LIVING_CONTEXT", "true").strip().lower() in {"1", "true", "yes", "on"}:
        from alisx.nexus.living_context import run_living_context
        append_stage(
            "living_context",
            lambda: ([], asdict(run_living_context(input_dir=input_dir, reports_dir=reports_dir))),
            ["LIVING_CONTEXT.md", "LIVING_CONTEXT.json"],
        )

    # Unified organism hardening: restore live state and validate route/action replay
    # before expensive hunters start. This does not replace request replay; it gives
    # later proof stages a living browser context and route-memory evidence.
    if os.getenv("ALISX_STATE_RESTORATION", "true").strip().lower() in {"1", "true", "yes", "on"}:
        from alisx.nexus.state_restoration import run_state_restoration
        append_stage(
            "state_restoration",
            lambda: run_state_restoration(input_dir=input_dir, reports_dir=reports_dir, attacker_cdp=attacker_cdp, victim_cdp=victim_cdp),
            ["STATE_RESTORATION.md", "STATE_RESTORATION.json"],
        )

    if os.getenv("ALISX_ROUTE_MEMORY_REPLAY", "true").strip().lower() in {"1", "true", "yes", "on"}:
        from alisx.nexus.route_memory_replay import run_route_memory_replay
        append_stage(
            "route_memory_replay",
            lambda: run_route_memory_replay(input_dir=input_dir, reports_dir=reports_dir, attacker_cdp=attacker_cdp, victim_cdp=victim_cdp),
            ["ROUTE_MEMORY_REPLAY.md", "ROUTE_MEMORY_REPLAY.json"],
        )

    if os.getenv("ALISX_AI_PRODUCT_MODEL", "true").strip().lower() in {"1", "true", "yes", "on"}:
        from alisx.nexus.ai_product_model import run_ai_product_model
        append_stage(
            "ai_product_model",
            lambda: ([], asdict(run_ai_product_model(input_dir=input_dir, reports_dir=reports_dir))),
            ["AI_PRODUCT_MODEL.md", "AI_PRODUCT_MODEL.json"],
        )

    if os.getenv("ALISX_AI_ORCHESTRATOR", "true").strip().lower() in {"1", "true", "yes", "on"}:
        from alisx.nexus.ai_orchestrator import run_ai_orchestrator
        append_stage(
            "ai_orchestrator",
            lambda: ([], asdict(run_ai_orchestrator(input_dir=input_dir, reports_dir=reports_dir, proofs_dir=proofs_dir, top=int(os.getenv("ALISX_AI_ORCHESTRATOR_TOP", "60"))))),
            ["AI_ORCHESTRATOR_PLAN.md", "AI_ORCHESTRATOR_PLAN.json", "AI_ORCHESTRATOR_PROMPTS.md"],
        )

    if os.getenv("ALISX_DEEP_SCENARIO_LIBRARY", "true").strip().lower() in {"1", "true", "yes", "on"}:
        from alisx.nexus.deep_scenario_library import run_deep_scenario_library
        append_stage(
            "deep_scenario_library",
            lambda: run_deep_scenario_library(reports_dir=reports_dir),
            ["DEEP_SCENARIO_LIBRARY.md", "DEEP_SCENARIO_LIBRARY.json"],
        )

    if os.getenv("ALISX_TARGET_PROFILE_PACKS", "true").strip().lower() in {"1", "true", "yes", "on"}:
        from alisx.nexus.target_profile_packs import run_target_profile_packs
        append_stage(
            "target_profile_packs",
            lambda: run_target_profile_packs(input_dir=input_dir, reports_dir=reports_dir),
            ["TARGET_PROFILE_PACKS.md", "TARGET_PROFILE_PACKS.json"],
        )

    if os.getenv("ALISX_ENTERPRISE_SCENARIO_PACK", "true").strip().lower() in {"1", "true", "yes", "on"}:
        from alisx.nexus.enterprise_scenario_pack import run_enterprise_scenario_pack
        append_stage(
            "enterprise_scenario_pack",
            lambda: run_enterprise_scenario_pack(input_dir=input_dir, reports_dir=reports_dir),
            ["ENTERPRISE_SCENARIO_PACK.md", "ENTERPRISE_SCENARIO_PACK.json", "ROLE_STATE_MATRIX.md", "ROLE_STATE_MATRIX.json"],
        )

    if os.getenv("ALISX_SCENARIO_ENGINE", "true").strip().lower() in {"1", "true", "yes", "on"}:
        from alisx.nexus.scenario_engine import run_scenario_engine
        append_stage(
            "scenario_engine",
            lambda: run_scenario_engine(input_dir=input_dir, reports_dir=reports_dir, attacker_cdp=attacker_cdp, victim_cdp=victim_cdp, top=min(top, 60)),
            ["SCENARIO_ENGINE.md", "SCENARIO_ENGINE.json"],
        )

    if os.getenv("ALISX_ACCOUNT_STATE_BUILDER", "true").strip().lower() in {"1", "true", "yes", "on"}:
        from alisx.nexus.account_state_builder import run_account_state_builder
        append_stage(
            "account_state_builder",
            lambda: run_account_state_builder(input_dir=input_dir, reports_dir=reports_dir),
            ["ACCOUNT_STATE_BUILDER.md", "ACCOUNT_STATE_BUILDER.json"],
        )

    # Heavy six-cycles remain available, but in the unified organism pipeline they
    # are not allowed to become a 20-minute blocker. They are skipped by default
    # and replaced by the lighter living_context + chain/evidence/executor path.
    if os.getenv("ALISX_SIX_CYCLES", "false").strip().lower() in {"1", "true", "yes", "on"} and os.getenv("ALISX_RUN_HEAVY_SIX_CYCLES", "false").strip().lower() in {"1", "true", "yes", "on"}:
        from alisx.nexus.six_cycle_orchestrator import run_six_cycles
        append_stage(
            "six_cycle_orchestrator",
            lambda: run_six_cycles(input_dir=input_dir, reports_dir=reports_dir, attacker_cdp=attacker_cdp, victim_cdp=victim_cdp),
            [
                "SIX_CYCLE_ORCHESTRATOR.md", "ENTITY_WAREHOUSE.md", "PAYLOAD_GENERATORS.md",
                "TASK_RUNNER.md", "DEEP_SEMANTIC_ORACLE.md", "BROWSER_INFRA_ORCHESTRATION.md", "FEEDBACK_LOOP.md"
            ],
        )

    from alisx.nexus.active_verify import run_active_verify
    append_stage(
        "active_verify",
        lambda: run_active_verify(input_dir=input_dir, report_dir=reports_dir, top=min(top, 80), min_score=min_score),
        ["NEXUS_VERIFIED.md", "NEXUS_VERIFIED.json", "NO_MONEY_HUNTER.md"],
    )

    from alisx.nexus.wide_hunter import run_wide_hunter
    append_stage(
        "wide_hunter",
        lambda: run_wide_hunter(input_dir=input_dir, report_dir=reports_dir, top=top, min_score=min_score, attacker_cdp=attacker_cdp, victim_cdp=victim_cdp),
        ["WIDE_HUNTER_MATRIX.md", "WIDE_HUNTER_MATRIX.json"],
    )

    from alisx.nexus.precision_hunter import run_precision_hunter
    append_stage(
        "precision_hunter",
        lambda: run_precision_hunter(input_dir=input_dir, report_dir=reports_dir, top=top, min_score=min_score, attacker_cdp=attacker_cdp, victim_cdp=victim_cdp),
        ["PRECISION_HUNTER.md", "PRECISION_HUNTER.json"],
    )

    if os.getenv("ALISX_REPLAY_RELIABILITY", "true").strip().lower() in {"1", "true", "yes", "on"}:
        from alisx.nexus.replay_reliability import run_replay_reliability
        append_stage(
            "replay_reliability",
            lambda: run_replay_reliability(reports_dir=reports_dir),
            ["REPLAY_RELIABILITY.md", "REPLAY_RELIABILITY.json"],
        )

    if os.getenv("ALISX_REPLAY_DOCTOR", "true").strip().lower() in {"1", "true", "yes", "on"}:
        from alisx.nexus.replay_doctor import run_replay_doctor
        append_stage(
            "replay_doctor_pre",
            lambda: ([], asdict(run_replay_doctor(reports_dir=reports_dir, proofs_dir=proofs_dir))),
            ["REPLAY_DOCTOR.md", "REPLAY_DOCTOR.json"],
        )

    from alisx.nexus.guided_hunter import run_guided_hunter
    append_stage(
        "guided_thinking",
        lambda: run_guided_hunter(input_dir=input_dir, reports_dir=reports_dir, top=min(top, 80), min_score=min_score),
        ["GUIDED_THINKING_CASES.md", "GUIDED_THINKING_CASES.json"],
    )

    from alisx.nexus.logic_fusion import build_logic_fusion
    append_stage(
        "logic_fusion",
        lambda: build_logic_fusion(input_dir=input_dir, reports_dir=reports_dir, top=20),
        ["LOGIC_FUSION.md", "LOGIC_FUSION.json"],
    )

    if os.getenv("ALISX_AI_ADVISOR", os.getenv("ALISX_ENABLE_AI_ADVISOR", "false")).strip().lower() in {"1", "true", "yes", "on"}:
        from alisx.nexus.ai_advisor import run_ai_advisor
        append_stage(
            "ai_advisor",
            lambda: run_ai_advisor(input_dir=input_dir, reports_dir=reports_dir, proofs_dir=proofs_dir, top=int(os.getenv("ALISX_AI_TOP", "35"))),
            ["AI_ADVISOR.md", "AI_ADVISOR.json"],
        )


    from alisx.nexus.chain_builder import build_chains
    append_stage(
        "chain_builder",
        lambda: build_chains(input_dir=input_dir, reports_dir=reports_dir, top=min(top, 50)),
        ["CHAIN_BUILDER.md", "CHAIN_BUILDER.json"],
    )

    if os.getenv("ALISX_IMPACT_CHAIN_ENGINE", "true").strip().lower() in {"1", "true", "yes", "on"}:
        from alisx.nexus.impact_chain_engine import run_impact_chain_engine
        append_stage(
            "impact_chain_engine",
            lambda: run_impact_chain_engine(reports_dir=reports_dir, top=int(os.getenv("ALISX_IMPACT_CHAIN_TOP", "80"))),
            ["IMPACT_CHAINS.md", "IMPACT_CHAINS.json"],
        )

    if os.getenv("ALISX_HIGH_ORDER_BUSINESS_LOGIC", "true").strip().lower() in {"1", "true", "yes", "on"}:
        from alisx.nexus.high_order_business_logic import run_high_order_business_logic
        append_stage(
            "high_order_business_logic",
            lambda: run_high_order_business_logic(input_dir=input_dir, reports_dir=reports_dir, top=int(os.getenv("ALISX_HIGH_ORDER_TOP", "80"))),
            ["HIGH_ORDER_BUSINESS_CHAINS.md", "HIGH_ORDER_BUSINESS_CHAINS.json", "SEMANTIC_UNDERSTANDING.md", "CROSS_ENDPOINT_CHAINING.md", "STATE_MACHINE_REASONING.md", "BUSINESS_IMPACT_SYNTHESIS.md"],
        )

    if os.getenv("ALISX_SEMANTIC_CORTEX", os.getenv("ALISX_AI_REASONING_ORCHESTRATOR", "true")).strip().lower() in {"1", "true", "yes", "on"}:
        from alisx.nexus.ai_reasoning_orchestrator import run_semantic_cortex
        append_stage(
            "semantic_cortex",
            lambda: run_semantic_cortex(input_dir=input_dir, reports_dir=reports_dir, proofs_dir=proofs_dir, top=int(os.getenv("ALISX_AI_REASONING_TOP", "50"))),
            [
                "SEMANTIC_CORTEX.md", "SEMANTIC_CORTEX.json", "SEMANTIC_CORTEX_MEMORY.md",
                "SEMANTIC_CORTEX_DIRECTIVES.md", "SEMANTIC_CORTEX_DIRECTIVES.json",
                "SEMANTIC_CORTEX_OPERATOR_DIRECTIVES.md", "SEMANTIC_CORTEX_FAILURE_ADAPTATION.md",
                "AI_REASONING_ORCHESTRATOR.md", "AI_REASONING_ORCHESTRATOR.json", "AI_REASONING_MEMORY.md",
                "AI_STRATEGY_DIRECTIVES.md", "AI_OPERATOR_DIRECTIVES.md", "AI_FAILURE_ADAPTATION.md",
            ],
        )

    if os.getenv("ALISX_AI_TASK_BRIDGE", "true").strip().lower() in {"1", "true", "yes", "on"}:
        from alisx.nexus.ai_task_bridge import run_ai_task_bridge
        append_stage(
            "ai_task_bridge",
            lambda: run_ai_task_bridge(reports_dir=reports_dir),
            ["AI_TASK_BRIDGE.md", "AI_TASK_BRIDGE.json"],
        )

    from alisx.nexus.adaptive_planner import build_adaptive_plan
    append_stage(
        "adaptive_attack_planner",
        lambda: build_adaptive_plan(input_dir=input_dir, reports_dir=reports_dir, top=min(top, 40)),
        ["ADAPTIVE_ATTACK_PLANNER.md", "ADAPTIVE_ATTACK_PLANNER.json"],
    )

    if os.getenv("ALISX_BUSINESS_DIRECTOR", "true").strip().lower() in {"1", "true", "yes", "on"}:
        from alisx.nexus.business_logic_director import build_business_logic_director
        append_stage(
            "business_logic_director",
            lambda: build_business_logic_director(reports_dir=reports_dir),
            ["BUSINESS_LOGIC_DIRECTOR.md", "BUSINESS_LOGIC_DIRECTOR.json"],
        )

    if os.getenv("ALISX_STATE_AWARE_CHAIN_EXECUTOR", "true").strip().lower() in {"1", "true", "yes", "on"}:
        from alisx.nexus.state_aware_chain_executor import run_state_aware_chain_executor
        append_stage(
            "state_aware_chain_executor",
            lambda: run_state_aware_chain_executor(reports_dir=reports_dir),
            ["STATE_AWARE_CHAIN_EXECUTOR.md", "STATE_AWARE_CHAIN_EXECUTOR.json"],
        )

    if os.getenv("ALISX_EVIDENCE_CHAIN_EXECUTOR", "true").strip().lower() in {"1", "true", "yes", "on"}:
        from alisx.nexus.evidence_chain_executor import run_evidence_chain_executor
        append_stage(
            "evidence_chain_executor",
            lambda: run_evidence_chain_executor(reports_dir=reports_dir),
            ["EVIDENCE_CHAIN_EXECUTOR.md", "EVIDENCE_CHAIN_EXECUTOR.json"],
        )

    if os.getenv("ALISX_STATEFUL_IMPACT_EXECUTOR", "true").strip().lower() in {"1", "true", "yes", "on"}:
        from alisx.nexus.stateful_impact_executor import run_stateful_impact_executor
        append_stage(
            "stateful_impact_executor",
            lambda: run_stateful_impact_executor(reports_dir=reports_dir),
            ["STATEFUL_IMPACT_EXECUTOR.md", "STATEFUL_IMPACT_EXECUTOR.json"],
        )

    if os.getenv("ALISX_CHAIN_MODULE_ROUTER", "true").strip().lower() in {"1", "true", "yes", "on"}:
        from alisx.nexus.chain_module_router import run_chain_module_router
        append_stage(
            "chain_module_router",
            lambda: run_chain_module_router(reports_dir=reports_dir),
            ["CHAIN_MODULE_ROUTER.md", "CHAIN_MODULE_ROUTER.json"],
        )

    if os.getenv("ALISX_ORGANISM_ARCHITECT", "true").strip().lower() in {"1", "true", "yes", "on"}:
        from alisx.nexus.organism_architect import run_organism_architect
        append_stage(
            "organism_architect_pre_task",
            lambda: ([], asdict(run_organism_architect(reports_dir=reports_dir, proofs_dir=proofs_dir))),
            ["ORGANISM_ARCHITECT.md", "ORGANISM_ARCHITECT.json", "ORGANISM_TASK_QUEUE.json"],
        )

    if os.getenv("ALISX_TASK_RUNNER_AFTER_DIRECTOR", "true").strip().lower() in {"1", "true", "yes", "on"}:
        from alisx.nexus.task_runner import run_task_runner
        append_stage(
            "task_runner_business_pass",
            lambda: run_task_runner(input_dir=input_dir, reports_dir=reports_dir, attacker_cdp=attacker_cdp, victim_cdp=victim_cdp),
            ["TASK_RUNNER.md", "TASK_RUNNER.json"],
        )

    if os.getenv("ALISX_FINAL_CHAIN_SYNTHESIS", "true").strip().lower() in {"1", "true", "yes", "on"}:
        from alisx.nexus.final_chain_synthesizer import run_final_chain_synthesis
        append_stage(
            "final_chain_synthesis",
            lambda: run_final_chain_synthesis(input_dir=input_dir, reports_dir=reports_dir, proofs_dir=proofs_dir, top=int(os.getenv("ALISX_FINAL_CHAIN_TOP", "40"))),
            ["FINAL_CHAIN_SYNTHESIS.md", "FINAL_CHAIN_SYNTHESIS.json", "OPERATOR_NEXT_ACTIONS.md"],
        )

    if os.getenv("ALISX_LIVING_CONTEXT_FINAL_REFRESH", "true").strip().lower() in {"1", "true", "yes", "on"}:
        from alisx.nexus.living_context import run_living_context as _run_living_context_final
        append_stage(
            "living_context_final",
            lambda: ([], asdict(_run_living_context_final(input_dir=input_dir, reports_dir=reports_dir))),
            ["LIVING_CONTEXT.md", "LIVING_CONTEXT.json"],
        )

    if os.getenv("ALISX_FINAL_CHAIN_EXECUTION_PASS", "true").strip().lower() in {"1", "true", "yes", "on"}:
        from alisx.nexus.evidence_chain_executor import run_evidence_chain_executor as _run_evidence_final
        from alisx.nexus.chain_module_router import run_chain_module_router as _run_router_final
        append_stage(
            "evidence_chain_final_pass",
            lambda: _run_evidence_final(reports_dir=reports_dir),
            ["EVIDENCE_CHAIN_EXECUTOR.md", "EVIDENCE_CHAIN_EXECUTOR.json"],
        )
        append_stage(
            "chain_module_router_final_pass",
            lambda: _run_router_final(reports_dir=reports_dir),
            ["CHAIN_MODULE_ROUTER.md", "CHAIN_MODULE_ROUTER.json"],
        )
        if os.getenv("ALISX_TASK_RUNNER_AFTER_FINAL", "true").strip().lower() in {"1", "true", "yes", "on"}:
            from alisx.nexus.task_runner import run_task_runner as _run_task_final
            append_stage(
                "task_runner_final_pass",
                lambda: _run_task_final(input_dir=input_dir, reports_dir=reports_dir, attacker_cdp=attacker_cdp, victim_cdp=victim_cdp),
                ["TASK_RUNNER.md", "TASK_RUNNER.json"],
            )

    if os.getenv("ALISX_BROWSER_AUTONOMY", "true").strip().lower() in {"1", "true", "yes", "on"}:
        from alisx.nexus.autonomous_browser_explorer import run_autonomous_browser_explorer
        append_stage(
            "autonomous_browser_explorer",
            lambda: run_autonomous_browser_explorer(reports_dir=reports_dir, attacker_cdp=attacker_cdp, victim_cdp=victim_cdp),
            ["AUTONOMOUS_BROWSER_EXPLORER.md", "AUTONOMOUS_BROWSER_EXPLORER.json"],
        )

    if os.getenv("ALISX_BROWSER_ACTION_AGENT", "true").strip().lower() in {"1", "true", "yes", "on"}:
        from alisx.nexus.browser_agent import run_browser_action_agent
        append_stage(
            "browser_action_agent",
            lambda: run_browser_action_agent(input_dir=input_dir, reports_dir=reports_dir, attacker_cdp=attacker_cdp, victim_cdp=victim_cdp, level=ui_level, max_actions=ui_max_actions),
            ["BROWSER_ACTION_AGENT.md", "BROWSER_ACTION_AGENT.json"],
        )

    from alisx.nexus.executor import run_nexus_executor
    append_stage(
        "auto_attack_executor",
        lambda: run_nexus_executor(input_dir=input_dir, report_dir=reports_dir, proofs_dir=proofs_dir, top=top, min_score=min_score, attacker_cdp=attacker_cdp, victim_cdp=victim_cdp),
        ["NEXUS_AUTO_ATTACK.md", "NEXUS_AUTO_ATTACK.json", str(proofs_dir / "PROOF_INDEX.md")],
    )

    if os.getenv("ALISX_REPLAY_DOCTOR", "true").strip().lower() in {"1", "true", "yes", "on"}:
        from alisx.nexus.replay_doctor import run_replay_doctor as _run_replay_doctor_after_executor
        append_stage(
            "replay_doctor_after_executor",
            lambda: ([], asdict(_run_replay_doctor_after_executor(reports_dir=reports_dir, proofs_dir=proofs_dir))),
            ["REPLAY_DOCTOR.md", "REPLAY_DOCTOR.json"],
        )

    if os.getenv("ALISX_TRUE_CONFIRMED_VERIFIER", "true").strip().lower() in {"1", "true", "yes", "on"}:
        from alisx.nexus.true_confirmed_verifier import run_true_confirmed_verifier
        append_stage(
            "true_confirmed_verifier",
            lambda: run_true_confirmed_verifier(reports_dir=reports_dir, proofs_dir=proofs_dir),
            ["TRUE_CONFIRMED_VERIFIER.md", "TRUE_CONFIRMED_VERIFIER.json"],
        )

    if os.getenv("ALISX_OWNERSHIP_PROOF_ENGINE", "true").strip().lower() in {"1", "true", "yes", "on"}:
        from alisx.nexus.ownership_proof_engine import run_ownership_proof_engine
        append_stage(
            "ownership_proof_engine",
            lambda: run_ownership_proof_engine(reports_dir=reports_dir, proofs_dir=proofs_dir),
            ["OWNERSHIP_PROOF_ENGINE.md", "OWNERSHIP_PROOF_ENGINE.json"],
        )

    if os.getenv("ALISX_ROOT_CAUSE_ENGINE", "true").strip().lower() in {"1", "true", "yes", "on"}:
        from alisx.nexus.root_cause_engine import run_root_cause_engine
        append_stage(
            "root_cause_engine",
            lambda: ([], asdict(run_root_cause_engine(reports_dir=reports_dir, proofs_dir=proofs_dir))),
            ["ROOT_CAUSE_ENGINE.md", "ROOT_CAUSE_ENGINE.json"],
        )


    if os.getenv("ALISX_SAFE_CONFIRMATION_BOUNDARY", "true").strip().lower() in {"1", "true", "yes", "on"}:
        from alisx.nexus.safe_confirmation_boundary import run_safe_confirmation_boundary
        append_stage(
            "safe_confirmation_boundary",
            lambda: ([], asdict(run_safe_confirmation_boundary(reports_dir=reports_dir, proofs_dir=proofs_dir))),
            ["SAFE_CONFIRMATION_BOUNDARY.md", "SAFE_CONFIRMATION_BOUNDARY.json", "SAFE_BOUNDARY_TASKS.json"],
        )
        if os.getenv("ALISX_TASK_RUNNER_AFTER_SAFE_BOUNDARY", "true").strip().lower() in {"1", "true", "yes", "on"}:
            from alisx.nexus.task_runner import run_task_runner as _run_task_safe_boundary
            append_stage(
                "task_runner_safe_boundary_pass",
                lambda: _run_task_safe_boundary(input_dir=input_dir, reports_dir=reports_dir, attacker_cdp=attacker_cdp, victim_cdp=victim_cdp),
                ["TASK_RUNNER.md", "TASK_RUNNER.json"],
            )
        from alisx.nexus.true_confirmed_verifier import run_true_confirmed_verifier as _run_true_after_safe_boundary
        append_stage(
            "true_confirmed_after_safe_boundary",
            lambda: _run_true_after_safe_boundary(reports_dir=reports_dir, proofs_dir=proofs_dir),
            ["TRUE_CONFIRMED_VERIFIER.md", "TRUE_CONFIRMED_VERIFIER.json"],
        )
        from alisx.nexus.ownership_proof_engine import run_ownership_proof_engine as _run_ownership_after_safe_boundary
        append_stage(
            "ownership_after_safe_boundary",
            lambda: _run_ownership_after_safe_boundary(reports_dir=reports_dir, proofs_dir=proofs_dir),
            ["OWNERSHIP_PROOF_ENGINE.md", "OWNERSHIP_PROOF_ENGINE.json"],
        )

    if os.getenv("ALISX_FINDING_PURSUIT_ENGINE", "true").strip().lower() in {"1", "true", "yes", "on"}:
        from alisx.nexus.finding_pursuit_engine import run_finding_pursuit_engine
        append_stage(
            "finding_pursuit_engine",
            lambda: ([], asdict(run_finding_pursuit_engine(reports_dir=reports_dir, proofs_dir=proofs_dir))),
            ["FINDING_PURSUIT_ENGINE.md", "FINDING_PURSUIT_ENGINE.json", "FINDING_PURSUIT_TASKS.json"],
        )
        if os.getenv("ALISX_TASK_RUNNER_AFTER_PURSUIT", "true").strip().lower() in {"1", "true", "yes", "on"}:
            from alisx.nexus.task_runner import run_task_runner as _run_task_pursuit
            append_stage(
                "task_runner_pursuit_pass",
                lambda: _run_task_pursuit(input_dir=input_dir, reports_dir=reports_dir, attacker_cdp=attacker_cdp, victim_cdp=victim_cdp),
                ["TASK_RUNNER.md", "TASK_RUNNER.json"],
            )
        from alisx.nexus.true_confirmed_verifier import run_true_confirmed_verifier as _run_true_after_pursuit
        append_stage(
            "true_confirmed_after_pursuit",
            lambda: _run_true_after_pursuit(reports_dir=reports_dir, proofs_dir=proofs_dir),
            ["TRUE_CONFIRMED_VERIFIER.md", "TRUE_CONFIRMED_VERIFIER.json"],
        )
        from alisx.nexus.ownership_proof_engine import run_ownership_proof_engine as _run_ownership_after_pursuit
        append_stage(
            "ownership_after_pursuit",
            lambda: _run_ownership_after_pursuit(reports_dir=reports_dir, proofs_dir=proofs_dir),
            ["OWNERSHIP_PROOF_ENGINE.md", "OWNERSHIP_PROOF_ENGINE.json"],
        )

    if os.getenv("ALISX_FOCUSED_HUNT_MODE", "true").strip().lower() in {"1", "true", "yes", "on"}:
        from alisx.nexus.focused_hunt_mode import run_focused_hunt_mode
        append_stage(
            "focused_hunt_mode",
            lambda: ([], asdict(run_focused_hunt_mode(reports_dir=reports_dir, proofs_dir=proofs_dir))),
            ["FOCUSED_HUNT_MODE.md", "FOCUSED_HUNT_MODE.json", "FOCUSED_HUNT_TASKS.json"],
        )
        if os.getenv("ALISX_RELENTLESS_INVESTIGATOR", "true").strip().lower() in {"1", "true", "yes", "on"}:
            from alisx.nexus.relentless_investigator import run_relentless_investigator
            append_stage(
                "relentless_investigator",
                lambda: ([], asdict(run_relentless_investigator(reports_dir=reports_dir, proofs_dir=proofs_dir))),
                ["RELENTLESS_INVESTIGATOR.md", "RELENTLESS_INVESTIGATOR.json", "RELENTLESS_TASKS.json"],
            )
        if os.getenv("ALISX_TASK_RUNNER_AFTER_FOCUSED_HUNT", "true").strip().lower() in {"1", "true", "yes", "on"}:
            from alisx.nexus.task_runner import run_task_runner as _run_task_focused
            append_stage(
                "task_runner_focused_hunt_pass",
                lambda: _run_task_focused(input_dir=input_dir, reports_dir=reports_dir, attacker_cdp=attacker_cdp, victim_cdp=victim_cdp),
                ["TASK_RUNNER.md", "TASK_RUNNER.json"],
            )
        from alisx.nexus.true_confirmed_verifier import run_true_confirmed_verifier as _run_true_after_focused
        append_stage(
            "true_confirmed_after_focused_hunt",
            lambda: _run_true_after_focused(reports_dir=reports_dir, proofs_dir=proofs_dir),
            ["TRUE_CONFIRMED_VERIFIER.md", "TRUE_CONFIRMED_VERIFIER.json"],
        )
        from alisx.nexus.ownership_proof_engine import run_ownership_proof_engine as _run_ownership_after_focused
        append_stage(
            "ownership_after_focused_hunt",
            lambda: _run_ownership_after_focused(reports_dir=reports_dir, proofs_dir=proofs_dir),
            ["OWNERSHIP_PROOF_ENGINE.md", "OWNERSHIP_PROOF_ENGINE.json"],
        )

        if os.getenv("ALISX_ROOT_CAUSE_ENGINE", "true").strip().lower() in {"1", "true", "yes", "on"}:
            from alisx.nexus.root_cause_engine import run_root_cause_engine as _run_root_after_focused
            append_stage(
                "root_cause_after_focused_hunt",
                lambda: ([], asdict(_run_root_after_focused(reports_dir=reports_dir, proofs_dir=proofs_dir))),
                ["ROOT_CAUSE_ENGINE.md", "ROOT_CAUSE_ENGINE.json"],
            )

    if os.getenv("ALISX_STRATEGIC_MEMORY", "true").strip().lower() in {"1", "true", "yes", "on"}:
        from alisx.nexus.strategic_memory import run_strategic_memory
        append_stage(
            "strategic_memory",
            lambda: ([], asdict(run_strategic_memory(reports_dir=reports_dir))),
            ["STRATEGIC_MEMORY.md", "STRATEGIC_MEMORY.json"],
        )

    if os.getenv("ALISX_NOISE_CONTROL", "true").strip().lower() in {"1", "true", "yes", "on"}:
        from alisx.nexus.noise_control import run_noise_control
        append_stage(
            "noise_control",
            lambda: run_noise_control(reports_dir=reports_dir),
            ["NOISE_CONTROL.md", "NOISE_CONTROL.json"],
        )

    if os.getenv("ALISX_ORGANISM_ARCHITECT", "true").strip().lower() in {"1", "true", "yes", "on"}:
        from alisx.nexus.organism_architect import run_organism_architect as _run_organism_final
        append_stage(
            "organism_architect_final",
            lambda: ([], asdict(_run_organism_final(reports_dir=reports_dir, proofs_dir=proofs_dir))),
            ["ORGANISM_ARCHITECT.md", "ORGANISM_ARCHITECT.json", "ORGANISM_TASK_QUEUE.json"],
        )

    if os.getenv("ALISX_PRODUCTION_READINESS", "true").strip().lower() in {"1", "true", "yes", "on"}:
        from alisx.nexus.production_readiness import run_production_readiness
        append_stage(
            "production_readiness",
            lambda: ([], asdict(run_production_readiness(reports_dir=reports_dir, proofs_dir=proofs_dir))),
            ["PRODUCTION_READINESS.md", "PRODUCTION_READINESS.json"],
        )

    if run_ui is None:
        run_ui = os.getenv("ALISX_FULL_AUTO_UI", "false").strip().lower() in {"1", "true", "yes", "on"}
    if run_ui:
        from alisx.nexus.ui_automation import run_ui_automation
        append_stage(
            "ui_automation",
            lambda: run_ui_automation(input_dir=input_dir, reports_dir=reports_dir, attacker_cdp=attacker_cdp, victim_cdp=victim_cdp, level=ui_level, max_actions=ui_max_actions),
            ["UI_AUTOMATION_REPORT.md", "UI_AUTOMATION_REPORT.json"],
        )

    if os.getenv("ALISX_PIPELINE_AUDITOR", "true").strip().lower() in {"1", "true", "yes", "on"}:
        from alisx.nexus.pipeline_auditor import run_pipeline_auditor
        append_stage(
            "pipeline_audit_post",
            lambda: ([], asdict(run_pipeline_auditor(input_dir=input_dir, reports_dir=reports_dir))),
            ["PIPELINE_AUDIT.md", "PIPELINE_AUDIT.json"],
        )

    if os.getenv("ALISX_CONTROL_BRAIN", "true").strip().lower() in {"1", "true", "yes", "on"}:
        from alisx.nexus.control_brain import run_control_brain
        append_stage(
            "control_brain_post",
            lambda: ([], asdict(run_control_brain(input_dir=input_dir, reports_dir=reports_dir, proofs_dir=proofs_dir, phase="post"))),
            ["CONTROL_BRAIN.md", "CONTROL_BRAIN.json", "UNIFIED_MEMORY.md", "MODULE_REGISTRY.md"],
        )

    from alisx.nexus.module_effectiveness import build_module_effectiveness
    append_stage(
        "module_effectiveness",
        lambda: ([], build_module_effectiveness(input_dir=input_dir, reports_dir=reports_dir, proofs_dir=proofs_dir)),
        ["MODULE_EFFECTIVENESS.md", "MODULE_EFFECTIVENESS.json"],
    )

    from alisx.nexus.proof_summarizer import build_final_proof_summary
    append_stage(
        "final_operator_summary",
        lambda: ([], build_final_proof_summary(reports_dir=reports_dir, proofs_dir=proofs_dir)),
        ["FINAL_OPERATOR_SUMMARY.md", "FINAL_OPERATOR_SUMMARY.json"],
    )

    from alisx.nexus.super_operator import build_super_operator_brief
    append_stage(
        "super_operator_brief",
        lambda: ([], build_super_operator_brief(reports_dir=reports_dir, proofs_dir=proofs_dir)),
        ["SUPER_OPERATOR_BRIEF.md", "SUPER_OPERATOR_BRIEF.json"],
    )

    if os.getenv("ALISX_PRODUCTION_READINESS", "true").strip().lower() in {"1", "true", "yes", "on"}:
        from alisx.nexus.production_readiness import run_production_readiness as _run_production_readiness_final
        append_stage(
            "production_readiness_final",
            lambda: ([], asdict(_run_production_readiness_final(reports_dir=reports_dir, proofs_dir=proofs_dir))),
            ["PRODUCTION_READINESS.md", "PRODUCTION_READINESS.json"],
        )

    finished = time.time()
    result = FullAutoResult(started, finished, str(input_dir), str(reports_dir), str(proofs_dir), stages)
    _write_full_auto_report(result, reports_dir)
    _write_pipeline_health(result, reports_dir, proofs_dir)
    return result


def _write_pipeline_health(result: FullAutoResult, reports_dir: Path, proofs_dir: Path) -> None:
    """Always-on operator health report.

    This is intentionally boring and durable: even when one stage fails, it
    writes what ran, what reports should exist, and which critical files are
    missing. It prevents silent half-runs from looking like total failure.
    """
    critical = [
        "FULL_AUTO_SUMMARY.md",
        "NEXUS_PLAN.md",
        "PRECISION_HUNTER.md",
        "NEXUS_AUTO_ATTACK.md",
        "AI_ADVISOR.md",
        "STATE_RESTORATION.md",
        "ROUTE_MEMORY_REPLAY.md",
        "OWNERSHIP_PROOF_ENGINE.md",
        "AUTONOMOUS_BROWSER_EXPLORER.md",
        "PROOF_INDEX.md",
        "FINAL_CHAIN_SYNTHESIS.md",
        "OPERATOR_NEXT_ACTIONS.md",
        "LIVING_CONTEXT.md",
        "CONTROL_BRAIN.md",
        "UNIFIED_MEMORY.md",
        "MODULE_REGISTRY.md",
        "MODULE_EFFECTIVENESS.md",
        "FINAL_OPERATOR_SUMMARY.md",
    ]
    lines = [
        "# ALIS X — Pipeline Health",
        "",
        f"- duration_so_far: **{result.duration_sec}s**",
        f"- stages_recorded: **{len(result.stages)}**",
        "",
        "## Stage status",
    ]
    for st in result.stages:
        lines.append(f"- `{st.name}`: **{st.status}** count={st.count}" + (f" error=`{st.error}`" if st.error else ""))
    lines += ["", "## Critical files"]
    for name in critical:
        path = proofs_dir / name if name == "PROOF_INDEX.md" else reports_dir / name
        lines.append(f"- `{name}`: {'OK' if path.exists() else 'MISSING'}")
    errors = [st for st in result.stages if st.status != "OK"]
    lines += ["", "## Operator guidance"]
    if errors:
        lines.append("- Pipeline did not fully fail; one or more modules errored and later stages may still continue.")
        lines.append("- Open the first ERROR stage above and its report file before changing config.")
    else:
        lines.append("- No stage-level exceptions recorded so far.")
    (reports_dir / "PIPELINE_HEALTH.md").write_text("\n".join(lines), encoding="utf-8")


def _write_full_auto_report(result: FullAutoResult, reports_dir: Path) -> None:
    data = {
        "started_at": result.started_at,
        "finished_at": result.finished_at,
        "duration_sec": result.duration_sec,
        "input_dir": result.input_dir,
        "reports_dir": result.reports_dir,
        "proofs_dir": result.proofs_dir,
        "stages": [asdict(s) for s in result.stages],
    }
    (reports_dir / "FULL_AUTO_SUMMARY.json").write_text(json.dumps(data, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    lines = [
        "# ALIS X — Full Auto Summary",
        "",
        "End-to-end organism pipeline: capture data → shared living context → platform/state intelligence → business chains → bounded verification → auto proof generation → final operator summary.",
        "",
        f"- duration: **{result.duration_sec}s**",
        f"- input: `{result.input_dir}`",
        f"- reports: `{result.reports_dir}`",
        f"- proofs: `{result.proofs_dir}`",
        "",
        "## Stages",
    ]
    for s in result.stages:
        lines.append(f"### {s.name} — {s.status}")
        if s.error:
            lines.append(f"- error: `{s.error}`")
        lines.append(f"- count: **{s.count}**")
        if s.summary:
            lines.append("- summary:")
            for k, v in s.summary.items():
                lines.append(f"  - `{k}`: `{v}`")
        if s.reports:
            lines.append("- reports:")
            for r in s.reports:
                lines.append(f"  - `{r}`")
        lines.append("")
    lines += [
        "## Manual confirmation entrypoint",
        "",
        "If proofs were generated, open:",
        "",
        "```powershell",
        "notepad .\\data\\proofs\\PROOF_INDEX.md",
        "```",
        "",
    ]
    (reports_dir / "FULL_AUTO_SUMMARY.md").write_text("\n".join(lines), encoding="utf-8")
