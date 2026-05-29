#!/usr/bin/env python3

from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
# When executed as `python scripts/alisx.py`, Python puts `scripts/` at
# sys.path[0].  Because this file is also named alisx.py, that path can shadow
# the real top-level `alisx/` package during subprocess smoke tests.  Always
# move the project root to the very front instead of only inserting it when
# missing.
ROOT_STR = str(ROOT)
while ROOT_STR in sys.path:
    sys.path.remove(ROOT_STR)
sys.path.insert(0, ROOT_STR)

from dotenv import load_dotenv
from alisx.core.env_policy import env_target_url
from alisx.core.startup_cleanup import cleanup_runtime_artifacts, write_cleanup_report


load_dotenv(ROOT / ".env")


def _startup_cleanup_for_args(args) -> None:
    command = getattr(args, "cmd", "") or getattr(args, "legacy_command", "")
    # Do not wipe data for passive metadata commands. Live/capture/pipeline commands clean before running.
    if command in {"doctor", "report", "benchmark", "deprecated"}:
        return
    dirs = []
    for name in ("input", "reports", "evidence", "proofs", "profiles"):
        value = getattr(args, name, None)
        if value:
            dirs.append(value)
    result = cleanup_runtime_artifacts(root=ROOT, extra_dirs=dirs)
    write_cleanup_report(result, reports_dir=getattr(args, "reports", "data/reports"))


from alisx.core.pipeline import AlisXPipeline
from alisx.core.nexus_pipeline import NexusPipeline
from alisx.core.config import SafetyConfig


def unified(args):
    if getattr(args, "profile", None):
        from alisx.cli import run_unified_command
        result = run_unified_command(args)
    else:
        from alisx.pipeline.unified_pipeline import run_unified_pipeline
        result = run_unified_pipeline(
            mode=args.mode,
            input_dir=args.input,
            reports_dir=args.reports,
            evidence_dir=args.evidence,
            decisions_path=args.decisions,
            seed_data_dir=args.seed_data,
            target_url=__import__("alisx.core.env_policy", fromlist=["env_target_url"]).env_target_url() or None,
        )
    from alisx.operator_ux import build_operator_summary, render_final_summary, render_progress_stages, write_operator_summary
    summary = build_operator_summary(result)
    write_operator_summary(result.reports_dir, summary, getattr(result, "stages", []))
    print("ALISX unified pipeline finished (ALIS X unified pipeline finished)")
    print(render_progress_stages(getattr(result, "stages", [])))
    print(render_final_summary(summary))
    try:
        from alisx.reporting.file_explainer import annotate_reports_and_proofs
        annotate_reports_and_proofs(args.reports, getattr(args, "proofs", "data/proofs"))
    except Exception:
        pass



def legacy_redirect(args):
    from alisx.legacy_redirect import redirect_legacy_command
    return redirect_legacy_command(args, command_name=getattr(args, "legacy_command", None))

def _mark_legacy_parser(parser, command_name: str):
    parser.set_defaults(func=legacy_redirect, legacy_command=command_name)
    return parser

def doctor(_args):
    cfg=SafetyConfig.from_env()
    print("ALIS X doctor")
    print(f"authorized_testing={cfg.authorized_testing}")
    print(f"active_mode={cfg.active_mode}")
    print(f"allow_mutations={cfg.allow_mutations}")
    print(f"target_domains={cfg.target_domains}")
    print("OK: project structure ready")

def ingest(args):
    p=AlisXPipeline(args.input, args.reports)
    st=p.ingest()
    print(f"ingested requests={len(st.requests)} objects={len(st.objects)} endpoints={len(st.endpoints)}")

def plan(args):
    p=AlisXPipeline(args.input, args.reports)
    p.ingest()
    missions=p.plan(args.min_score)
    print(f"missions={len(missions)} written to {args.reports}")

def run(args):
    # Safe runner: builds NEXUS reasoning plan and proof contracts. Actual active replay remains behind project safety policy.
    n=NexusPipeline(args.input, args.reports).run(args.min_score)
    print(f"nexus requests={len(n.state.requests)} invariants={len(n.invariants)} hypotheses={len(n.hypotheses)}")
    print(f"planned {len([h for h in n.hypotheses if h.priority >= args.min_score])} missions for {args.minutes} minute window")
    print("active replay remains policy-gated; execute only authorized proof contracts in scope")


def full(args):
    """Compatibility wrapper: full is the live organism flow."""
    return organism(args)

def nexus(args):
    n=NexusPipeline(args.input, args.reports).run(args.min_score)
    print("ALIS NEXUS built")
    print(f"requests={len(n.state.requests)} objects={len(n.objects)} endpoints={len(n.endpoints)} invariants={len(n.invariants)} hypotheses={len(n.hypotheses)} coverage_debt={len(n.coverage_debt)}")
    print(f"reports written to {args.reports}: NEXUS_EXHIBIT.md, NEXUS_PLAN.md, NEXUS_COVERAGE_DEBT.md")

def verify(args):
    # verify is a legacy command. It must redirect to the unified decision
    # pipeline instead of running the old active verifier, which can hang and
    # can bypass canonical final-decision gates.
    return legacy_redirect(args)


def wide(args):
    from alisx.nexus.wide_hunter import run_wide_hunter
    results = run_wide_hunter(
        input_dir=args.input,
        report_dir=args.reports,
        top=args.top,
        min_score=args.min_score,
        attacker_cdp=getattr(args, "attacker_cdp", None),
        victim_cdp=getattr(args, "victim_cdp", None),
    )
    counts = {}
    for r in results:
        counts[r.verdict] = counts.get(r.verdict, 0) + 1
    print("ALIS X wide hunter finished")
    print(" ".join(f"{k}={v}" for k, v in sorted(counts.items())))
    print(f"reports written to {args.reports}: WIDE_HUNTER_MATRIX.md, WIDE_HUNTER_MATRIX.json")




def living_context(args):
    from alisx.nexus.living_context import run_living_context
    ctx = run_living_context(input_dir=args.input, reports_dir=args.reports)
    print("ALIS X living context built")
    print(f"platform={ctx.platform_type} requests={ctx.request_count} empty_account_mode={ctx.empty_account_mode} ready_chains={len(ctx.ready_chain_ids)}")
    print(f"reports written to {args.reports}: LIVING_CONTEXT.md, LIVING_CONTEXT.json")


def pipeline_audit(args):
    from alisx.nexus.pipeline_auditor import run_pipeline_auditor
    audit = run_pipeline_auditor(input_dir=args.input, reports_dir=args.reports)
    print("ALIS X pipeline audit finished")
    print(f"requests={audit.request_count} graphql={audit.graphql_count} paired={audit.paired_endpoint_count} blockers={len(audit.blockers)}")
    if audit.blockers:
        print("blockers=" + ",".join(audit.blockers[:6]))
    print(f"reports written to {args.reports}: PIPELINE_AUDIT.md, PIPELINE_AUDIT.json")


def unified_memory(args):
    from alisx.nexus.unified_memory import run_unified_memory
    mem = run_unified_memory(input_dir=args.input, reports_dir=args.reports)
    print("ALIS X unified memory finished")
    print(f"endpoints={mem.endpoint_count} checked={mem.checked_count} not_checked={mem.not_checked_count} duplicates={mem.duplicate_rows}")
    print(f"reports written to {args.reports}: UNIFIED_MEMORY.md, UNIFIED_MEMORY.json")


def module_registry(args):
    from alisx.nexus.module_registry import write_module_registry_report
    data = write_module_registry_report(reports_dir=args.reports)
    print("ALIS X module registry finished")
    print(f"canonical={data.get('canonical_count')} nexus_py_modules={data.get('nexus_py_modules')} legacy={len(data.get('legacy_or_experimental', {}))}")
    print(f"reports written to {args.reports}: MODULE_REGISTRY.md, MODULE_REGISTRY.json")


def control_brain(args):
    from alisx.nexus.control_brain import run_control_brain
    brain = run_control_brain(input_dir=args.input, reports_dir=args.reports, proofs_dir=args.proofs, phase=getattr(args, 'phase', 'manual'))
    print("ALIS X control brain finished")
    print(f"readiness={brain.readiness} score={brain.organism_score} decisions={len(brain.decisions)} blockers={len(brain.blockers)}")
    print(f"reports written to {args.reports}: CONTROL_BRAIN.md, CONTROL_BRAIN.json")


def full_auto(args):
    from alisx.nexus.full_auto import run_full_auto
    res = run_full_auto(
        input_dir=args.input,
        reports_dir=args.reports,
        proofs_dir=args.proofs,
        attacker_cdp=getattr(args, "attacker_cdp", None),
        victim_cdp=getattr(args, "victim_cdp", None),
        min_score=args.min_score,
        top=args.top,
        ui_level=getattr(args, "ui_level", None),
        ui_max_actions=getattr(args, "ui_max_actions", None),
        run_ui=getattr(args, "ui_auto", False),
    )
    print("ALIS X full-auto finished")
    print(f"duration={res.duration_sec}s stages={len(res.stages)}")
    for st in res.stages:
        print(f"{st.name}: {st.status} count={st.count} summary={st.summary if st.summary else ''}{' error='+st.error if st.error else ''}")
    print(f"reports written to {args.reports}: FULL_AUTO_SUMMARY.md")
    print(f"proof index: {args.proofs}/PROOF_INDEX.md")


def auto_attack(args):
    from alisx.nexus.executor import run_nexus_executor
    proofs = run_nexus_executor(
        input_dir=args.input,
        report_dir=args.reports,
        proofs_dir=getattr(args, "proofs", "data/proofs"),
        top=args.top,
        min_score=args.min_score,
        attacker_cdp=getattr(args, "attacker_cdp", None),
        victim_cdp=getattr(args, "victim_cdp", None),
    )
    counts = {}
    for p in proofs:
        counts[p.verdict] = counts.get(p.verdict, 0) + 1
    print("ALIS NEXUS auto-attack executor finished")
    print(" ".join(f"{k}={v}" for k, v in sorted(counts.items())))
    print(f"reports written to {args.reports}: NEXUS_AUTO_ATTACK.md, NEXUS_AUTO_ATTACK.json")
    print(f"proof index: {getattr(args, 'proofs', 'data/proofs')}/PROOF_INDEX.md")


def precision(args):
    from alisx.nexus.precision_hunter import run_precision_hunter
    results = run_precision_hunter(
        input_dir=args.input,
        report_dir=args.reports,
        top=args.top,
        min_score=args.min_score,
        attacker_cdp=getattr(args, "attacker_cdp", None),
        victim_cdp=getattr(args, "victim_cdp", None),
    )
    counts = {}
    for r in results:
        counts[r.verdict] = counts.get(r.verdict, 0) + 1
    print("ALIS X precision hunter finished")
    print(" ".join(f"{k}={v}" for k, v in sorted(counts.items())))
    print(f"reports written to {args.reports}: PRECISION_HUNTER.md, PRECISION_HUNTER.json")


def guided(args):
    from alisx.nexus.guided_hunter import run_guided_hunter
    cases = run_guided_hunter(input_dir=args.input, reports_dir=args.reports, top=args.top, min_score=args.min_score)
    print("ALIS X guided thinking layer finished")
    print(f"cases={len(cases)}")
    print(f"reports written to {args.reports}: GUIDED_THINKING_CASES.md, GUIDED_THINKING_CASES.json")


def novice(args):
    from alisx.nexus.novice_triage import run_novice_triage
    cases = run_novice_triage(input_dir=args.input, reports_dir=args.reports, top=args.top, min_score=args.min_score)
    print("ALIS X novice mode finished")
    print(f"cases={len(cases)}")
    if cases:
        best = cases[0]
        print(f"START HERE: {best.case_id} {best.confidence} score={best.score} category={best.category}")
        print(best.title)
    print(f"reports written to {args.reports}: NOVICE_START_HERE.md, NOVICE_START_HERE.json")


def logic(args):
    from alisx.nexus.logic_fusion import build_logic_fusion
    cases = build_logic_fusion(input_dir=args.input, reports_dir=args.reports, top=args.top)
    print("ALIS X logic fusion finished")
    print(f"chains={len(cases)}")
    if cases:
        best = cases[0]
        print(f"BEST: {best.chain_id} flow={best.flow} score={best.score} next={best.next_action}")
    print(f"reports written to {args.reports}: LOGIC_FUSION.md, LOGIC_FUSION.json")


def run_best(args):
    from alisx.nexus.novice_triage import run_best_case
    best = run_best_case(input_dir=args.input, reports_dir=args.reports, min_score=args.min_score)
    print("ALIS X run-best")
    if not best:
        print("No ready case. Make a fresh attach-capture with attacker/victim and --keep-secrets.")
        return
    print(f"{best.case_id} - {best.title}")
    print(f"confidence={best.confidence} score={best.score}/100 category={best.category}")
    print("\nDO THIS NOW:")
    for i, step in enumerate(best.do_this_now, 1):
        print(f"{i}. {step}")
    print("\nCOMMAND:")
    print(best.one_command)
    print("\nBUG IF:")
    print(best.bug_if)
    print("\nPROTECTED IF:")
    print(best.protected_if)
    print(f"\nFull report: {args.reports}/NOVICE_START_HERE.md")




def chains(args):
    from alisx.nexus.chain_builder import build_chains
    res = build_chains(input_dir=args.input, reports_dir=args.reports, top=args.top)
    print("ALIS X chain builder finished")
    print(f"chains={len(res)}")
    print(f"reports written to {args.reports}: CHAIN_BUILDER.md, CHAIN_BUILDER.json")


def adaptive(args):
    from alisx.nexus.adaptive_planner import build_adaptive_plan
    res = build_adaptive_plan(input_dir=args.input, reports_dir=args.reports, top=args.top)
    print("ALIS X adaptive planner finished")
    print(f"plans={len(res)}")
    print(f"reports written to {args.reports}: ADAPTIVE_ATTACK_PLANNER.md, ADAPTIVE_ATTACK_PLANNER.json")


def browser_agent(args):
    from alisx.nexus.browser_agent import run_browser_action_agent
    res = run_browser_action_agent(input_dir=args.input, reports_dir=args.reports, attacker_cdp=args.attacker_cdp, victim_cdp=args.victim_cdp, level=args.level, max_actions=args.max_actions)
    counts = {}
    for x in res:
        counts[x.verdict] = counts.get(x.verdict, 0) + 1
    print("ALIS X browser action agent finished")
    print(" ".join(f"{k}={v}" for k, v in sorted(counts.items())))
    print(f"reports written to {args.reports}: BROWSER_ACTION_AGENT.md, BROWSER_ACTION_AGENT.json")






def state_restoration(args):
    from alisx.nexus.state_restoration import run_state_restoration
    res = run_state_restoration(input_dir=args.input, reports_dir=args.reports, attacker_cdp=args.attacker_cdp, victim_cdp=args.victim_cdp)
    ready = len([x for x in res if getattr(x, "ready", False)])
    print("ALIS X state restoration finished")
    print(f"snapshots={len(res)} ready={ready}")
    print(f"reports written to {args.reports}: STATE_RESTORATION.md, STATE_RESTORATION.json")


def route_memory_replay(args):
    from alisx.nexus.route_memory_replay import run_route_memory_replay
    res = run_route_memory_replay(input_dir=args.input, reports_dir=args.reports, attacker_cdp=args.attacker_cdp, victim_cdp=args.victim_cdp)
    counts = {}
    for x in res: counts[x.verdict] = counts.get(x.verdict, 0) + 1
    print("ALIS X route memory replay finished")
    print(" ".join(f"{k}={v}" for k, v in sorted(counts.items())))
    print(f"reports written to {args.reports}: ROUTE_MEMORY_REPLAY.md, ROUTE_MEMORY_REPLAY.json")


def ownership_proof(args):
    from alisx.nexus.ownership_proof_engine import run_ownership_proof_engine
    res = run_ownership_proof_engine(reports_dir=args.reports, proofs_dir=args.proofs)
    counts = {}
    for x in res: counts[x.verdict] = counts.get(x.verdict, 0) + 1
    print("ALIS X ownership proof engine finished")
    print(" ".join(f"{k}={v}" for k, v in sorted(counts.items())))
    print(f"reports written to {args.reports}: OWNERSHIP_PROOF_ENGINE.md, OWNERSHIP_PROOF_ENGINE.json")


def browser_autonomy(args):
    from alisx.nexus.autonomous_browser_explorer import run_autonomous_browser_explorer
    res = run_autonomous_browser_explorer(reports_dir=args.reports, attacker_cdp=args.attacker_cdp, victim_cdp=args.victim_cdp)
    counts = {}
    for x in res: counts[x.verdict] = counts.get(x.verdict, 0) + 1
    print("ALIS X autonomous browser explorer finished")
    print(" ".join(f"{k}={v}" for k, v in sorted(counts.items())))
    print(f"reports written to {args.reports}: AUTONOMOUS_BROWSER_EXPLORER.md, AUTONOMOUS_BROWSER_EXPLORER.json")


def organism_architect(args):
    from alisx.nexus.organism_architect import run_organism_architect
    res = run_organism_architect(reports_dir=args.reports, proofs_dir=args.proofs, top=args.top)
    print("ALIS X organism architect finished")
    print(f"score={res.organism_score} tasks={res.task_count} bottlenecks={len(res.top_bottlenecks)}")
    print(f"reports written to {args.reports}: ORGANISM_ARCHITECT.md, ORGANISM_TASK_QUEUE.json")


def production_readiness(args):
    from alisx.nexus.production_readiness import run_production_readiness
    res = run_production_readiness(reports_dir=args.reports, proofs_dir=args.proofs)
    print("ALIS X production readiness finished")
    print(f"score={res.score} verdict={res.verdict}")
    if res.blockers:
        print("blockers=" + "; ".join(res.blockers[:5]))
    print(f"reports written to {args.reports}: PRODUCTION_READINESS.md, PRODUCTION_READINESS.json")


def release_gate(args):
    from alisx.nexus.release_gate import run_release_gate
    res = run_release_gate(input_dir=args.input, reports_dir=args.reports, proofs_dir=args.proofs, phase=getattr(args, "phase", "preflight"))
    print("ALIS X release gate finished")
    print(f"verdict={res.verdict} score={res.score}/100 requests={res.request_count} roles={res.roles}")
    if res.blockers:
        print("blockers=" + "; ".join(res.blockers[:6]))
    if res.warnings:
        print("warnings=" + "; ".join(res.warnings[:6]))
    print(f"reports written to {args.reports}: RELEASE_GATE.md, RELEASE_GATE.json")



def finding_pursuit(args):
    from alisx.nexus.finding_pursuit_engine import run_finding_pursuit_engine
    res = run_finding_pursuit_engine(reports_dir=args.reports, proofs_dir=args.proofs, top=args.top)
    print("ALIS X finding pursuit engine finished")
    print(f"candidates={res.candidates_seen} tasks={res.task_count}")
    print(f"reports written to {args.reports}: FINDING_PURSUIT_ENGINE.md, FINDING_PURSUIT_TASKS.json")


def focused_hunt(args):
    from alisx.nexus.focused_hunt_mode import run_focused_hunt_mode
    res = run_focused_hunt_mode(reports_dir=args.reports, proofs_dir=args.proofs, top=args.top, max_depth=args.max_depth)
    print("ALIS X focused hunt mode finished")
    print(f"threads={res.thread_count} tasks={res.task_count} max_depth={res.max_depth}")
    print(f"reports written to {args.reports}: FOCUSED_HUNT_MODE.md, FOCUSED_HUNT_TASKS.json")



def relentless_investigator(args):
    from alisx.nexus.relentless_investigator import run_relentless_investigator
    res = run_relentless_investigator(reports_dir=args.reports, proofs_dir=args.proofs, top=args.top, max_depth=args.max_depth)
    print("ALIS X relentless investigator finished")
    print(f"threads={res.thread_count} tasks={res.task_count} max_depth={res.max_depth}")
    print(f"reports written to {args.reports}: RELENTLESS_INVESTIGATOR.md, RELENTLESS_TASKS.json")


def strategic_memory(args):
    from alisx.nexus.strategic_memory import run_strategic_memory
    res = run_strategic_memory(reports_dir=args.reports)
    print("ALIS X strategic memory finished")
    print(f"signals={res.signal_count}")
    print(f"reports written to {args.reports}: STRATEGIC_MEMORY.md, STRATEGIC_MEMORY.json")



def replay_doctor(args):
    from alisx.nexus.replay_doctor import run_replay_doctor
    res = run_replay_doctor(reports_dir=args.reports, proofs_dir=args.proofs)
    print("ALIS X replay doctor finished")
    print(f"problems={res.problem_count} categories={res.categories}")
    print(f"reports written to {args.reports}: REPLAY_DOCTOR.md, REPLAY_DOCTOR.json")


def root_cause(args):
    from alisx.nexus.root_cause_engine import run_root_cause_engine
    res = run_root_cause_engine(reports_dir=args.reports, proofs_dir=args.proofs)
    print("ALIS X root cause engine finished")
    print(f"threads={res.thread_count}")
    print(f"reports written to {args.reports}: ROOT_CAUSE_ENGINE.md, ROOT_CAUSE_ENGINE.json")

def safe_boundary(args):
    from alisx.nexus.safe_confirmation_boundary import run_safe_confirmation_boundary
    res = run_safe_confirmation_boundary(reports_dir=args.reports, proofs_dir=args.proofs, top=args.top, max_depth=args.max_depth)
    print("ALIS X safe confirmation boundary finished")
    print(f"threads={res.thread_count} tasks={res.task_count} max_depth={res.max_depth}")
    print(f"reports written to {args.reports}: SAFE_CONFIRMATION_BOUNDARY.md, SAFE_BOUNDARY_TASKS.json")

def enterprise_scenarios(args):
    from alisx.nexus.enterprise_scenario_pack import run_enterprise_scenario_pack
    res = run_enterprise_scenario_pack(input_dir=args.input, reports_dir=args.reports)
    print("ALIS X enterprise scenario pack finished")
    print(f"scenarios={len(res)}")
    print(f"reports written to {args.reports}: ENTERPRISE_SCENARIO_PACK.md, ROLE_STATE_MATRIX.md")

def target_profiles(args):
    from alisx.nexus.target_profile_packs import run_target_profile_packs
    res = run_target_profile_packs(input_dir=args.input, reports_dir=args.reports)
    print("ALIS X target profile packs finished")
    print(f"profiles={len(res)}")
    print(f"reports written to {args.reports}: TARGET_PROFILE_PACKS.md, TARGET_PROFILE_PACKS.json")

def account_state(args):
    from alisx.nexus.account_state_builder import run_account_state_builder
    res = run_account_state_builder(input_dir=args.input, reports_dir=args.reports)
    print("ALIS X account state builder finished")
    print(f"plans={len(res)}")
    print(f"reports written to {args.reports}: ACCOUNT_STATE_BUILDER.md, ACCOUNT_STATE_BUILDER.json")

def evidence_chain(args):
    from alisx.nexus.evidence_chain_executor import run_evidence_chain_executor
    res = run_evidence_chain_executor(reports_dir=args.reports)
    print("ALIS X evidence chain executor finished")
    print(f"tasks={len(res)}")
    print(f"reports written to {args.reports}: EVIDENCE_CHAIN_EXECUTOR.md, EVIDENCE_CHAIN_EXECUTOR.json")


def final_chain(args):
    from alisx.nexus.final_chain_synthesizer import run_final_chain_synthesis
    res = run_final_chain_synthesis(input_dir=args.input, reports_dir=args.reports, proofs_dir=args.proofs, top=args.top)
    print("ALIS X final chain synthesis finished")
    ready = len([x for x in res if getattr(x, "status", "") == "READY_TO_VALIDATE"])
    print(f"chains={len(res)} ready={ready}")
    print(f"reports written to {args.reports}: FINAL_CHAIN_SYNTHESIS.md, OPERATOR_NEXT_ACTIONS.md")

def scenario_engine(args):
    from alisx.nexus.scenario_engine import run_scenario_engine
    res = run_scenario_engine(input_dir=args.input, reports_dir=args.reports, attacker_cdp=getattr(args, "attacker_cdp", None), victim_cdp=getattr(args, "victim_cdp", None), top=getattr(args, "top", None))
    print("ALIS X scenario engine finished")
    print(f"scenarios={len(res)}")
    print(f"reports written to {args.reports}: SCENARIO_ENGINE.md, SCENARIO_ENGINE.json")

def business_director(args):
    from alisx.nexus.business_logic_director import build_business_logic_director
    res = build_business_logic_director(reports_dir=args.reports)
    print("ALIS X business logic director finished")
    print(f"directives={len(res)}")
    print(f"reports written to {args.reports}: BUSINESS_LOGIC_DIRECTOR.md, BUSINESS_LOGIC_DIRECTOR.json")

def module_effectiveness(args):
    from alisx.nexus.module_effectiveness import build_module_effectiveness
    data = build_module_effectiveness(input_dir=args.input, reports_dir=args.reports, proofs_dir=args.proofs)
    print("ALIS X module effectiveness finished")
    print(f"top_endpoints={len(data.get('top_endpoints', []))} modules={len(data.get('modules', []))}")
    print(f"reports written to {args.reports}: MODULE_EFFECTIVENESS.md, MODULE_EFFECTIVENESS.json")


def super_brief(args):
    from alisx.nexus.super_operator import build_super_operator_brief
    data = build_super_operator_brief(reports_dir=args.reports, proofs_dir=args.proofs)
    print("ALIS X super operator brief finished")
    print(f"proofs_total={data.get('proofs_total')} stages={data.get('stage_count')}")
    print(f"reports written to {args.reports}: SUPER_OPERATOR_BRIEF.md, SUPER_OPERATOR_BRIEF.json")


def six_cycles(args):
    from alisx.nexus.six_cycle_orchestrator import run_six_cycles
    stages = run_six_cycles(input_dir=args.input, reports_dir=args.reports, attacker_cdp=getattr(args, "attacker_cdp", None), victim_cdp=getattr(args, "victim_cdp", None))
    print("ALIS X six-cycle orchestrator finished")
    for st in stages:
        print(f"{st.name}: {st.status} enabled={st.enabled} count={st.count}{' error='+st.error if st.error else ''}")
    print(f"reports written to {args.reports}: SIX_CYCLE_ORCHESTRATOR.md, ENTITY_WAREHOUSE.md, PAYLOAD_GENERATORS.md, TASK_RUNNER.md, DEEP_SEMANTIC_ORACLE.md, BROWSER_INFRA_ORCHESTRATION.md, FEEDBACK_LOOP.md")

def live_refresh(args):
    from alisx.nexus.live_session_refresh import run_live_session_refresh
    res = run_live_session_refresh(
        input_dir=args.input,
        reports_dir=args.reports,
        attacker_cdp=getattr(args, "attacker_cdp", None),
        victim_cdp=getattr(args, "victim_cdp", None),
        keep_secrets=getattr(args, "keep_secrets", True),
    )
    print("ALIS X live session refresh finished")
    print(f"actions={len(res.actions)} attacker={res.capture_stats.get('attacker',0)} victim={res.capture_stats.get('victim',0)} skipped={res.capture_stats.get('skipped_out_of_scope',0)}")
    print(f"reports written to {args.reports}: LIVE_SESSION_REFRESH.md, LIVE_SESSION_REFRESH.json")



def crumb_expander(args):
    from dataclasses import asdict
    from alisx.nexus.crumb_expander import run_crumb_expander
    res = run_crumb_expander(input_dir=args.input, reports_dir=args.reports)
    print("ALIS X crumb expander finished")
    print(f"mode={res.mode} low_data={res.low_data} empty_account={res.empty_account_likely} markers={len(res.markers)} tasks={len(res.discovery_tasks)}")
    print(f"reports written to {args.reports}: CRUMB_EXPANDER.md, CRUMB_EXPANDER.json, CRUMB_DISCOVERY_TASKS.json")


def chain_router(args):
    from alisx.nexus.chain_module_router import run_chain_module_router
    res = run_chain_module_router(reports_dir=args.reports)
    print("ALIS X chain module router finished")
    print(f"routed_tasks={len(res)}")
    print(f"reports written to {args.reports}: CHAIN_MODULE_ROUTER.md, CHAIN_MODULE_ROUTER.json")

def ui_auto(args):
    from alisx.nexus.ui_automation import run_ui_automation
    actions = run_ui_automation(
        input_dir=args.input,
        reports_dir=args.reports,
        attacker_cdp=getattr(args, "attacker_cdp", None),
        victim_cdp=getattr(args, "victim_cdp", None),
        level=getattr(args, "level", None),
        max_actions=getattr(args, "max_actions", None),
    )
    counts = {}
    for a in actions:
        counts[a.verdict] = counts.get(a.verdict, 0) + 1
    print("ALIS X UI automation finished")
    print(" ".join(f"{k}={v}" for k, v in sorted(counts.items())))
    print(f"reports written to {args.reports}: UI_AUTOMATION_REPORT.md, UI_AUTOMATION_REPORT.json")


def ai_advisor(args):
    from alisx.nexus.ai_advisor import run_ai_advisor
    res = run_ai_advisor(input_dir=args.input, reports_dir=args.reports, proofs_dir=args.proofs, top=args.top, aggression=args.aggression)
    print("ALIS X AI advisor finished")
    print(f"advices={len(res)}")
    print(f"reports written to {args.reports}: AI_ADVISOR.md, AI_ADVISOR.json")




def target_intelligence(args):
    from alisx.nexus.target_intelligence import run_target_intelligence
    res = run_target_intelligence(input_dir=args.input, reports_dir=args.reports)
    print("ALIS X target intelligence finished")
    print(f"platform={res.platform_type} confidence={res.confidence} surfaces={len(res.surfaces)}")
    print(f"reports written to {args.reports}: TARGET_INTELLIGENCE.md, TARGET_INTELLIGENCE.json")


def account_state_matrix(args):
    from alisx.nexus.account_state_matrix import run_account_state_matrix
    res = run_account_state_matrix(input_dir=args.input, reports_dir=args.reports)
    print("ALIS X account state matrix finished")
    print(f"cells={len(res.cells)} paired_families={len(res.paired_families)} missing_pairs={len(res.missing_pairs)}")
    print(f"reports written to {args.reports}: ACCOUNT_STATE_MATRIX.md, ACCOUNT_STATE_MATRIX.json")


def deep_scenarios(args):
    from alisx.nexus.deep_scenario_library import run_deep_scenario_library
    res = run_deep_scenario_library(reports_dir=args.reports)
    print("ALIS X deep scenario library finished")
    print(f"scenarios={len(res)}")
    print(f"reports written to {args.reports}: DEEP_SCENARIO_LIBRARY.md, DEEP_SCENARIO_LIBRARY.json")


def ai_product_model(args):
    from alisx.nexus.ai_product_model import run_ai_product_model
    res = run_ai_product_model(input_dir=args.input, reports_dir=args.reports)
    print("ALIS X AI product model finished")
    print(f"platform={res.platform_type} zones={len(res.zones)} hypotheses={len(res.strategic_hypotheses)} model_used={res.model_used}")
    if res.model_error:
        print(f"model_error={res.model_error}")
    print(f"reports written to {args.reports}: AI_PRODUCT_MODEL.md, AI_PRODUCT_MODEL.json")


def state_aware_chain(args):
    from alisx.nexus.state_aware_chain_executor import run_state_aware_chain_executor
    res = run_state_aware_chain_executor(reports_dir=args.reports)
    print("ALIS X state-aware chain executor finished")
    print(f"tasks={len(res)}")
    print(f"reports written to {args.reports}: STATE_AWARE_CHAIN_EXECUTOR.md, STATE_AWARE_CHAIN_EXECUTOR.json")

def ai_reasoning(args):
    from alisx.nexus.ai_reasoning_orchestrator import run_semantic_cortex
    res = run_semantic_cortex(input_dir=args.input, reports_dir=args.reports, proofs_dir=args.proofs, top=args.top, aggression=args.aggression)
    directives = res.get("directives", [])
    semantic_map = res.get("semantic_map", {})
    print("ALIS X semantic cortex finished")
    print(f"directives={len(directives)} families={len(semantic_map.get('semantic_families', {}))} model_used={res.get('model', {}).get('used')}")
    if res.get('model', {}).get('error'):
        print(f"model_error={res.get('model', {}).get('error')}")
    print(f"reports written to {args.reports}: SEMANTIC_CORTEX.md, SEMANTIC_CORTEX_DIRECTIVES.md")



def _run_post_stage(args, name: str, fn):
    """Visible post-capture stage wrapper for legacy attach flags.

    This prevents silent post-Ctrl+C hangs: terminal shows stage start,
    heartbeat, done/error and CURRENT_STAGE.md/json is updated.
    """
    from alisx.nexus.runtime_trace import trace_stage
    reports = getattr(args, "reports", "data/reports")
    with trace_stage(name, reports):
        return fn()

def _run_nexus_and_verify(args, label: str):
    """Redirect post-capture legacy analysis flags to the unified pipeline.

    STEP 30 retires duplicate verifier/proof/report paths from the canonical
    operator flow. Capture still collects input, but post-capture analysis now
    enters the same DecisionEngine/reporting path as `alisx unified`.
    """
    from alisx.legacy_redirect import redirect_legacy_command

    print(f"post-{label} legacy analysis flags are retired; using unified pipeline")
    return redirect_legacy_command(args, command_name=f"{label}:post_capture_analysis")

def capture(args):
    from alisx.capture.dual_browser import run_dual_capture
    target_url = env_target_url()
    if not target_url:
        raise SystemExit("Set ALISX_TARGET_URL in .env")
    stats = run_dual_capture(target_url, input_dir=args.input, profile_dir=args.profiles, headless=args.headless, keep_secrets=args.keep_secrets)
    print(f"capture saved attacker={stats.attacker} victim={stats.victim} skipped_out_of_scope={stats.skipped_out_of_scope}")
    if args.analyze_on_exit:
        _run_nexus_and_verify(args, "capture")


def attach(args):
    from alisx.capture.dual_browser import run_attached_capture
    target_url = env_target_url()
    stats = run_attached_capture(
        attacker_cdp=args.attacker_cdp,
        victim_cdp=args.victim_cdp,
        url=target_url if args.open_url_if_empty else None,
        input_dir=args.input,
        keep_secrets=args.keep_secrets,
    )
    print(f"attached capture saved attacker={stats.attacker} victim={stats.victim} skipped_out_of_scope={stats.skipped_out_of_scope}")
    if args.analyze_on_exit:
        _run_nexus_and_verify(args, "attach")


def organism(args):
    """One-command living-organism launch.

    The operator should not have to manually remember capture -> nexus -> full-auto
    ordering. This command is the canonical high-level entrypoint:
    1) verify project/scope readiness;
    2) capture live browser traffic with attacker/victim identity;
    3) preserve sessions/cookies when explicitly requested or enabled by env;
    4) run the unified full-auto/golden pipeline over the captured organism state;
    5) emit final operator reports.
    """
    import os
    from pathlib import Path

    from alisx.core.runtime_matrix import matrix as runtime_matrix

    runtime = runtime_matrix()
    target_url = env_target_url()
    if not target_url:
        raise SystemExit("Set ALISX_TARGET_URL in .env")
    # Authorization/risk controls are governed centrally by alisx.core.runtime_matrix.
    # Do not block the living capture flow with legacy env flags here.

    input_dir = Path(args.input)
    reports_dir = Path(args.reports)
    proofs_dir = Path(args.proofs)
    input_dir.mkdir(parents=True, exist_ok=True)
    reports_dir.mkdir(parents=True, exist_ok=True)
    proofs_dir.mkdir(parents=True, exist_ok=True)

    keep_secrets = args.keep_secrets or os.getenv("ALISX_CAPTURE_KEEP_SECRETS", "false").strip().lower() in {"1", "true", "yes", "on"}

    print("ALIS X ORGANISM MODE")
    print(f"target={target_url}")
    print(f"input={input_dir} reports={reports_dir} proofs={proofs_dir}")
    print(f"mode={args.browser_mode} keep_secrets={keep_secrets} min_score={args.min_score} top={args.top}")
    print("Step 1/2: live capture. Log in/click flows in the opened/attached browsers.")
    print("Press Ctrl+C once when you are done clicking. ALIS X will continue into the organism pipeline automatically.")

    if not args.skip_capture:
        if args.browser_mode == "attach":
            from alisx.capture.dual_browser import run_attached_capture
            stats = run_attached_capture(
                attacker_cdp=args.attacker_cdp,
                victim_cdp=args.victim_cdp,
                url=target_url if args.open_url_if_empty else None,
                input_dir=input_dir,
                keep_secrets=keep_secrets,
            )
        else:
            from alisx.capture.dual_browser import run_dual_capture
            stats = run_dual_capture(
                target_url,
                input_dir=input_dir,
                profile_dir=args.profiles,
                headless=args.headless,
                keep_secrets=keep_secrets,
            )
        print(f"organism capture saved attacker={stats.attacker} victim={stats.victim} skipped_out_of_scope={stats.skipped_out_of_scope}")
    else:
        print("Step 1/2 skipped: using existing data/input capture.")

    print("Step 2/2: unified full-auto/golden organism pipeline.")
    from alisx.nexus.full_auto import run_full_auto
    result = run_full_auto(
        input_dir=input_dir,
        reports_dir=reports_dir,
        proofs_dir=proofs_dir,
        attacker_cdp=args.attacker_cdp if args.browser_mode == "attach" else None,
        victim_cdp=args.victim_cdp if args.browser_mode == "attach" else None,
        min_score=args.min_score,
        top=args.top,
        ui_level=args.ui_level,
        ui_max_actions=args.ui_max_actions,
        run_ui=args.ui_auto,
    )

    ok = len([s for s in result.stages if s.status == "OK"])
    errors = [s for s in result.stages if s.status == "ERROR"]
    interrupted = [s for s in result.stages if s.status == "INTERRUPTED"]
    print("ALIS X organism finished")
    print(f"stages={len(result.stages)} ok={ok} errors={len(errors)} interrupted={len(interrupted)}")
    if errors:
        print("errors=" + "; ".join(f"{e.name}:{e.error}" for e in errors[:5]))
    print(f"reports written to {reports_dir}: FULL_AUTO_SUMMARY.md, PIPELINE_HEALTH.md, EVALUATION_DASHBOARD.md")
    print(f"proof index: {proofs_dir}/PROOF_INDEX.md")

    print("Step 3/3: final unified Decision/Evidence pipeline.")
    try:
        from alisx.pipeline.unified_pipeline import run_unified_pipeline
        from alisx.operator_ux import build_operator_summary, render_final_summary, render_progress_stages, write_operator_summary

        unified_result = run_unified_pipeline(
            mode="FINAL_DECISION_ONLY",
            input_dir=input_dir,
            reports_dir=reports_dir,
            evidence_dir=getattr(args, "evidence", "data/evidence"),
            decisions_path=getattr(args, "decisions", str(reports_dir / "FINAL_DECISIONS.json")),
            target_url=target_url,
        )
        summary = build_operator_summary(unified_result)
        write_operator_summary(unified_result.reports_dir, summary, getattr(unified_result, "stages", []))
        print("ALIS X final unified decision pipeline finished")
        print(render_progress_stages(getattr(unified_result, "stages", [])))
        print(render_final_summary(summary))
        try:
            from alisx.reporting.file_explainer import annotate_reports_and_proofs
            annotate_reports_and_proofs(reports_dir, proofs_dir)
        except Exception as note_exc:
            print(f"[ALIS][organism:warn] report annotation failed: {type(note_exc).__name__}: {note_exc}")
    except Exception as exc:
        print(f"[ALIS][organism:warn] final unified decision pipeline failed: {type(exc).__name__}: {exc}")
        print("Legacy full-auto reports were still written. Check the error above and data/reports for partial results.")


def capture_plan(args):
    # Capture has already produced data/input; build NEXUS plan immediately.
    n=NexusPipeline(args.input, args.reports).run(args.min_score)
    print(f"nexus capture-plan requests={len(n.state.requests)} objects={len(n.objects)} endpoints={len(n.endpoints)} hypotheses={len(n.hypotheses)}")

ap=argparse.ArgumentParser("alisx")
sub=ap.add_subparsers(required=True, dest="cmd")
for name, fn in [("doctor",doctor),("ingest",ingest),("plan",plan),("run",run),("nexus",nexus),("capture-plan",capture_plan)]:
    sp=sub.add_parser(name)
    sp.set_defaults(func=fn)
    sp.add_argument("--input", default="data/input")
    sp.add_argument("--reports", default="data/reports")
    sp.add_argument("--minutes", type=int, default=120)
    sp.add_argument("--min-score", type=int, default=60)

sp=sub.add_parser("verify", help="Deprecated: redirects to unified pipeline.")
_mark_legacy_parser(sp, "verify")
sp.add_argument("--input", default="data/input")
sp.add_argument("--reports", default="data/reports")
sp.add_argument("--evidence", default=None)
sp.add_argument("--decisions", default=None)
sp.add_argument("--seed-data", "--seed-data-dir", dest="seed_data", default="seed_data")
sp.add_argument("--target-url", default=None)
sp.add_argument("--min-score", type=int, default=40)
sp.add_argument("--top", type=int, default=20)


sp=sub.add_parser("wide", help="Run wide multi-target proof checks across high-value captured traffic.")
_mark_legacy_parser(sp, "wide")
sp.add_argument("--input", default="data/input")
sp.add_argument("--reports", default="data/reports")
sp.add_argument("--min-score", type=int, default=25)
sp.add_argument("--top", type=int, default=80)
sp.add_argument("--attacker-cdp", default=None, help="Optional attacker Chrome CDP endpoint for browser-native replay.")
sp.add_argument("--victim-cdp", default=None, help="Optional victim Chrome CDP endpoint for browser-native replay.")


sp=sub.add_parser("precision", help="Run six-layer precision hunter: CDP-native replay, flow/state, ownership, mutation intelligence, safe proof engine.")
_mark_legacy_parser(sp, "precision")
sp.add_argument("--input", default="data/input")
sp.add_argument("--reports", default="data/reports")
sp.add_argument("--min-score", type=int, default=25)
sp.add_argument("--top", type=int, default=120)
sp.add_argument("--attacker-cdp", default=None, help="Optional attacker Chrome CDP endpoint for browser-native replay.")
sp.add_argument("--victim-cdp", default=None, help="Optional victim Chrome CDP endpoint for browser-native replay.")


sp=sub.add_parser("guided", help="Build deep guided proof cases: scenario, state explanation, safe manual checks, and real-world bypass playbook for authorized testing.")
sp.set_defaults(func=guided)
sp.add_argument("--input", default="data/input")
sp.add_argument("--reports", default="data/reports")
sp.add_argument("--min-score", type=int, default=25)
sp.add_argument("--top", type=int, default=40)

sp=sub.add_parser("novice", help="Generate beginner-first triage: top 3-5 cases, exact steps, one command, and bug/protected contracts.")
_mark_legacy_parser(sp, "novice")
sp.add_argument("--input", default="data/input")
sp.add_argument("--reports", default="data/reports")
sp.add_argument("--min-score", type=int, default=25)
sp.add_argument("--top", type=int, default=5)

sp=sub.add_parser("logic", help="Build scenario chains, safe state mutation plans, and adaptive retry strategy from captured traffic.")
_mark_legacy_parser(sp, "logic")
sp.add_argument("--input", default="data/input")
sp.add_argument("--reports", default="data/reports")
sp.add_argument("--top", type=int, default=12)

sp=sub.add_parser("run-best", help="Print only the single best next check for a beginner.")
sp.set_defaults(func=run_best)
sp.add_argument("--input", default="data/input")
sp.add_argument("--reports", default="data/reports")
sp.add_argument("--min-score", type=int, default=25)

sp=sub.add_parser("target-intelligence", help="Classify the target platform and high-value zones from captured traffic.")
sp.set_defaults(func=target_intelligence)
sp.add_argument("--input", default="data/input")
sp.add_argument("--reports", default="data/reports")

sp=sub.add_parser("account-state-matrix", help="Build role/state matrix for mature platform proof chains.")
sp.set_defaults(func=account_state_matrix)
sp.add_argument("--input", default="data/input")
sp.add_argument("--reports", default="data/reports")

sp=sub.add_parser("ai-product-model", help="Build DeepSeek/local product-level security model from target intelligence and state matrix.")
sp.set_defaults(func=ai_product_model)
sp.add_argument("--input", default="data/input")
sp.add_argument("--reports", default="data/reports")

sp=sub.add_parser("deep-scenarios", help="Build deep scenario library selected from target intelligence and state matrix.")
sp.set_defaults(func=deep_scenarios)
sp.add_argument("--reports", default="data/reports")

sp=sub.add_parser("state-aware-chain", help="Build state-aware before/after chain executor tasks.")
sp.set_defaults(func=state_aware_chain)
sp.add_argument("--reports", default="data/reports")

sp=sub.add_parser("target-profiles", help="Build target-specific rich profile packs for X-like/social/crypto/enterprise targets.")
sp.set_defaults(func=target_profiles)
sp.add_argument("--input", default="data/input")
sp.add_argument("--reports", default="data/reports")

sp=sub.add_parser("account-state", help="Build safe role/state preparation plans from target profiles.")
sp.set_defaults(func=account_state)
sp.add_argument("--input", default="data/input")
sp.add_argument("--reports", default="data/reports")

sp=sub.add_parser("evidence-chain", help="Build unified evidence-first chain task queue.")
sp.set_defaults(func=evidence_chain)
sp.add_argument("--reports", default="data/reports")

sp=sub.add_parser("crumb-expander", help="Build small-account crumb discovery tasks from sparse captures.")
sp.set_defaults(func=crumb_expander)
sp.add_argument("--input", default="data/input")
sp.add_argument("--reports", default="data/reports")

sp=sub.add_parser("chain-router", help="Route proof-chain stages to concrete validation modules.")
sp.set_defaults(func=chain_router)
sp.add_argument("--reports", default="data/reports")

sp=sub.add_parser("final-chain", help="Synthesize final operator-ready proof chains from all reports.")
_mark_legacy_parser(sp, "final_chain")
sp.add_argument("--input", default="data/input")
sp.add_argument("--reports", default="data/reports")
sp.add_argument("--proofs", default="data/proofs")
sp.add_argument("--top", type=int, default=40)

sp=sub.add_parser("ui-auto", help="Run controlled UI automation over already-open Chrome sessions to create fresh state for proof cases.")
sp.set_defaults(func=ui_auto)
sp.add_argument("--input", default="data/input")
sp.add_argument("--reports", default="data/reports")
sp.add_argument("--attacker-cdp", default="http://127.0.0.1:9222")
sp.add_argument("--victim-cdp", default="http://127.0.0.1:9333")
sp.add_argument("--level", type=int, default=None, help="Override ALISX_UI_AUTOMATION_LEVEL: 0 off, 1 plan, 2 navigate, 3 safe clicks, 4 inspect, 5 safe filter fill, 6 submit candidates for manual confirmation.")
sp.add_argument("--max-actions", type=int, default=None)

sp=sub.add_parser("auto-attack", help="Run validation-first automatic executor over NEXUS/captured hypotheses and generate PoC proof files.")
_mark_legacy_parser(sp, "auto_attack")
sp.add_argument("--input", default="data/input")
sp.add_argument("--reports", default="data/reports")
sp.add_argument("--proofs", default="data/proofs")
sp.add_argument("--min-score", type=int, default=25)
sp.add_argument("--top", type=int, default=80)
sp.add_argument("--attacker-cdp", default="http://127.0.0.1:9222")
sp.add_argument("--victim-cdp", default="http://127.0.0.1:9333")


sp=sub.add_parser("full-auto", help="Run the complete automatic safe bug-bounty pipeline over already captured traffic and generate reports/proofs.")
_mark_legacy_parser(sp, "full_auto")
sp.add_argument("--input", default="data/input")
sp.add_argument("--reports", default="data/reports")
sp.add_argument("--proofs", default="data/proofs")
sp.add_argument("--min-score", type=int, default=25)
sp.add_argument("--top", type=int, default=120)
sp.add_argument("--attacker-cdp", default="http://127.0.0.1:9222")
sp.add_argument("--victim-cdp", default="http://127.0.0.1:9333")
sp.add_argument("--ui-auto", action="store_true", help="Also run controlled UI automation as part of full-auto.")
sp.add_argument("--ui-level", type=int, default=None)
sp.add_argument("--ui-max-actions", type=int, default=None)


sp=sub.add_parser("chains", help="Build business-logic attack chains from captured flows.")
sp.set_defaults(func=chains)
sp.add_argument("--input", default="data/input")
sp.add_argument("--reports", default="data/reports")
sp.add_argument("--top", type=int, default=40)

sp=sub.add_parser("adaptive", help="Build adaptive attack planner from chain map.")
sp.set_defaults(func=adaptive)
sp.add_argument("--input", default="data/input")
sp.add_argument("--reports", default="data/reports")
sp.add_argument("--top", type=int, default=30)

sp=sub.add_parser("browser-agent", help="Run safe browser action agent over attached Chrome sessions to create/inspect state.")
sp.set_defaults(func=browser_agent)
sp.add_argument("--input", default="data/input")
sp.add_argument("--reports", default="data/reports")
sp.add_argument("--attacker-cdp", default="http://127.0.0.1:9222")
sp.add_argument("--victim-cdp", default="http://127.0.0.1:9333")
sp.add_argument("--level", type=int, default=None)
sp.add_argument("--max-actions", type=int, default=None)



sp=sub.add_parser("state-restore", help="Validate/restore live browser state snapshots before proof execution.")
sp.set_defaults(func=state_restoration)
sp.add_argument("--input", default="data/input")
sp.add_argument("--reports", default="data/reports")
sp.add_argument("--attacker-cdp", default="http://127.0.0.1:9222")
sp.add_argument("--victim-cdp", default="http://127.0.0.1:9333")

sp=sub.add_parser("route-memory-replay", help="Run route/action-based replay fallback and natural network capture.")
sp.set_defaults(func=route_memory_replay)
sp.add_argument("--input", default="data/input")
sp.add_argument("--reports", default="data/reports")
sp.add_argument("--attacker-cdp", default="http://127.0.0.1:9222")
sp.add_argument("--victim-cdp", default="http://127.0.0.1:9333")

sp=sub.add_parser("ownership-proof", help="Promote confirmed access proofs only with owner/entity and impact evidence.")
_mark_legacy_parser(sp, "ownership_proof")
sp.add_argument("--reports", default="data/reports")
sp.add_argument("--proofs", default="data/proofs")

sp=sub.add_parser("browser-autonomy", help="Run stronger safe browser autonomy and route discovery.")
sp.set_defaults(func=browser_autonomy)
sp.add_argument("--reports", default="data/reports")
sp.add_argument("--attacker-cdp", default="http://127.0.0.1:9222")
sp.add_argument("--victim-cdp", default="http://127.0.0.1:9333")


sp=sub.add_parser("organism-architect", help="Merge all AI/chain/replay/proof reports into one executable organism task queue.")
sp.set_defaults(func=organism_architect)
sp.add_argument("--reports", default="data/reports")
sp.add_argument("--proofs", default="data/proofs")
sp.add_argument("--top", type=int, default=None)

sp=sub.add_parser("production-readiness", help="Score whether the current run is ready for serious operator use.")
_mark_legacy_parser(sp, "production_readiness")
sp.add_argument("--reports", default="data/reports")
sp.add_argument("--proofs", default="data/proofs")


sp=sub.add_parser("release-gate", help="Deterministic architecture/run preflight: tells if ALIS X is ready for capture or golden run.")
sp.set_defaults(func=release_gate)
sp.add_argument("--input", default="data/input")
sp.add_argument("--reports", default="data/reports")
sp.add_argument("--proofs", default="data/proofs")
sp.add_argument("--phase", default="preflight", choices=["preflight", "pre_capture", "post_golden"])



sp=sub.add_parser("finding-pursuit", help="Close high-value suspects with follow-up owner/entity/impact evidence tasks.")
sp.set_defaults(func=finding_pursuit)
sp.add_argument("--reports", default="data/reports")
sp.add_argument("--proofs", default="data/proofs")
sp.add_argument("--top", type=int, default=None)


sp=sub.add_parser("focused-hunt", help="Hold only the top high-value threads and pursue deterministic owner/entity/impact closure deeply.")
sp.set_defaults(func=focused_hunt)
sp.add_argument("--reports", default="data/reports")
sp.add_argument("--proofs", default="data/proofs")
sp.add_argument("--top", type=int, default=None)
sp.add_argument("--max-depth", type=int, default=None)

sp=sub.add_parser("relentless-investigator", help="Deeply pursue the top threads until deterministic closure tasks are exhausted.")
sp.set_defaults(func=relentless_investigator)
sp.add_argument("--reports", default="data/reports")
sp.add_argument("--proofs", default="data/proofs")
sp.add_argument("--top", type=int, default=None)
sp.add_argument("--max-depth", type=int, default=None)

sp=sub.add_parser("strategic-memory", help="Build run-local learning ledger from verifier/replay/focused-hunt outputs.")
sp.set_defaults(func=strategic_memory)
sp.add_argument("--reports", default="data/reports")


sp=sub.add_parser("replay-doctor", help="Classify replay failures/degraded checks and suggest fallback execution paths.")
sp.set_defaults(func=replay_doctor)
sp.add_argument("--reports", default="data/reports")
sp.add_argument("--proofs", default="data/proofs")

sp=sub.add_parser("root-cause", help="Build root-cause hypotheses from suspects, ownership evidence, replay doctor, and proof outputs.")
sp.set_defaults(func=root_cause)
sp.add_argument("--reports", default="data/reports")
sp.add_argument("--proofs", default="data/proofs")

sp=sub.add_parser("safe-boundary", help="Drive top-3 findings to safe confirmation boundary and stop before foreign data extraction.")
_mark_legacy_parser(sp, "safe_boundary")
sp.add_argument("--reports", default="data/reports")
sp.add_argument("--proofs", default="data/proofs")
sp.add_argument("--top", type=int, default=None)
sp.add_argument("--max-depth", type=int, default=None)

sp=sub.add_parser("enterprise-scenarios", help="Build rich-platform enterprise scenario pack and role/state matrix.")
sp.set_defaults(func=enterprise_scenarios)
sp.add_argument("--input", default="data/input")
sp.add_argument("--reports", default="data/reports")

sp=sub.add_parser("scenario-engine", help="Build high-level business scenarios and safe coverage actions.")
sp.set_defaults(func=scenario_engine)
sp.add_argument("--input", default="data/input")
sp.add_argument("--reports", default="data/reports")
sp.add_argument("--attacker-cdp", default="http://127.0.0.1:9222")
sp.add_argument("--victim-cdp", default="http://127.0.0.1:9333")
sp.add_argument("--top", type=int, default=50)

sp=sub.add_parser("business-director", help="Build 10x business-logic directives from scenarios/chains/entities.")
sp.set_defaults(func=business_director)
sp.add_argument("--reports", default="data/reports")

sp=sub.add_parser("ai-advisor", help="Run optional DeepSeek/OpenAI-compatible AI advisor over captured context and reports.")
sp.set_defaults(func=ai_advisor)
sp.add_argument("--input", default="data/input")
sp.add_argument("--reports", default="data/reports")
sp.add_argument("--proofs", default="data/proofs")
sp.add_argument("--top", type=int, default=35)
sp.add_argument("--aggression", type=int, default=None, help="Override ALISX_AI_AGGRESSION_LEVEL 0-6 for this run.")

sp=sub.add_parser("ai-reasoning", help="Compatibility alias: run the semantic cortex over platform memory and reports.")
sp.set_defaults(func=ai_reasoning)
sp.add_argument("--input", default="data/input")
sp.add_argument("--reports", default="data/reports")
sp.add_argument("--proofs", default="data/proofs")
sp.add_argument("--top", type=int, default=None)
sp.add_argument("--aggression", type=int, default=None)

sp=sub.add_parser("semantic-cortex", help="Run DeepSeek/local semantic cortex inside the unified ALIS organism.")
sp.set_defaults(func=ai_reasoning)
sp.add_argument("--input", default="data/input")
sp.add_argument("--reports", default="data/reports")
sp.add_argument("--proofs", default="data/proofs")
sp.add_argument("--top", type=int, default=None)
sp.add_argument("--aggression", type=int, default=None)

sp=sub.add_parser("six-cycles", help="Run the six high-level cycles: State, Payloads, Action, Verdict, Infra, Loop.")
sp.set_defaults(func=six_cycles)
sp.add_argument("--input", default="data/input")
sp.add_argument("--reports", default="data/reports")
sp.add_argument("--attacker-cdp", default="http://127.0.0.1:9222")
sp.add_argument("--victim-cdp", default="http://127.0.0.1:9333")

sp=sub.add_parser("live-refresh", help="Reconnect to live Chrome sessions, refresh logged-in tabs, recrawl known target routes, and capture fresh session-bound traffic before replay/attack.")
sp.set_defaults(func=live_refresh)
sp.add_argument("--input", default="data/input")
sp.add_argument("--reports", default="data/reports")
sp.add_argument("--attacker-cdp", default="http://127.0.0.1:9222")
sp.add_argument("--victim-cdp", default="http://127.0.0.1:9333")
sp.add_argument("--keep-secrets", action="store_true")
sp.add_argument("--max-routes", type=int, default=None)
sp.add_argument("--wait-ms", type=int, default=None)

sp=sub.add_parser("living-context", help="Build the single shared organism context from captured traffic and reports.")
sp.set_defaults(func=living_context)
sp.add_argument("--input", default="data/input")
sp.add_argument("--reports", default="data/reports")

sp=sub.add_parser("pipeline-audit", help="Check captured data, pairing, GraphQL/readiness, and report health before/after full-auto.")
sp.set_defaults(func=pipeline_audit)
sp.add_argument("--input", default="data/input")
sp.add_argument("--reports", default="data/reports")

sp=sub.add_parser("unified-memory", help="Build one coverage memory: checked, unchecked, follow-up, duplicates.")
sp.set_defaults(func=unified_memory)
sp.add_argument("--input", default="data/input")
sp.add_argument("--reports", default="data/reports")

sp=sub.add_parser("module-registry", help="Write canonical module ownership map and duplicate/orphan review.")
sp.set_defaults(func=module_registry)
sp.add_argument("--reports", default="data/reports")

sp=sub.add_parser("control-brain", help="Run the central ALIS decision brain over audit, memory, registry, and reports.")
_mark_legacy_parser(sp, "control_brain")
sp.add_argument("--input", default="data/input")
sp.add_argument("--reports", default="data/reports")
sp.add_argument("--proofs", default="data/proofs")
sp.add_argument("--phase", default="manual")

sp=sub.add_parser("module-effectiveness", help="Show which attack modules are actually active and which endpoints they cover.")
sp.set_defaults(func=module_effectiveness)
sp.add_argument("--input", default="data/input")
sp.add_argument("--reports", default="data/reports")
sp.add_argument("--proofs", default="data/proofs")

sp=sub.add_parser("super-brief", help="Build one operator brief from all reports/proofs.")
_mark_legacy_parser(sp, "super_brief")
sp.add_argument("--reports", default="data/reports")
sp.add_argument("--proofs", default="data/proofs")

sp=sub.add_parser("organism", help="One-command living organism: capture/attach browsers, then run unified full-auto/golden pipeline and reports.", description="One-command living organism: capture/attach browsers, then run unified full-auto/golden pipeline and reports.")
sp.set_defaults(func=organism)
sp.add_argument("--url", default=None, help="Target URL. Target is ALISX_TARGET_URL from .env; this flag no longer selects the live target.")
sp.add_argument("--input", default="data/input")
sp.add_argument("--reports", default="data/reports")
sp.add_argument("--proofs", default="data/proofs")
sp.add_argument("--evidence", default="data/evidence")
sp.add_argument("--decisions", default="data/reports/FINAL_DECISIONS.json")
sp.add_argument("--profiles", default="data/browser_profiles")
sp.add_argument("--min-score", type=int, default=25)
sp.add_argument("--top", type=int, default=120)
sp.add_argument("--browser-mode", choices=["launch", "attach"], default="launch", help="launch = ALIS opens two Playwright profiles; attach = connect to existing Chrome CDP sessions.")
sp.add_argument("--attacker-cdp", default="http://127.0.0.1:9222")
sp.add_argument("--victim-cdp", default="http://127.0.0.1:9333")
sp.add_argument("--open-url-if-empty", action="store_true", help="Attach mode only: open --url only if an attached browser has no tabs.")
sp.add_argument("--headless", action="store_true")
sp.add_argument("--keep-secrets", action="store_true", help="Store auth/cookie headers locally. Also enabled by ALISX_CAPTURE_KEEP_SECRETS=true.")
sp.add_argument("--skip-capture", action="store_true", help="Skip browser capture and run the organism pipeline over existing data/input.")
sp.add_argument("--ui-auto", action="store_true", help="Run controlled UI automation inside the organism pipeline.")
sp.add_argument("--ui-level", type=int, default=None)
sp.add_argument("--ui-max-actions", type=int, default=None)


sp=sub.add_parser("full", help="One-command FULL organism flow: attach/capture browsers, then run all organism analysis and final decisions.", description="One-command FULL organism flow: attach/capture browsers, then run all organism analysis and final decisions.")
sp.set_defaults(func=organism)
sp.add_argument("--url", default=None, help="Target URL. Target is ALISX_TARGET_URL from .env; this flag no longer selects the live target.")
sp.add_argument("--input", default="data/input")
sp.add_argument("--reports", default="data/reports")
sp.add_argument("--proofs", default="data/proofs")
sp.add_argument("--evidence", default="data/evidence")
sp.add_argument("--decisions", default="data/reports/FINAL_DECISIONS.json")
sp.add_argument("--profiles", default="data/browser_profiles")
sp.add_argument("--min-score", type=int, default=25)
sp.add_argument("--top", type=int, default=120)
sp.add_argument("--browser-mode", choices=["launch", "attach"], default="attach", help="launch = ALIS opens two Playwright profiles; attach = connect to existing Chrome CDP sessions.")
sp.add_argument("--attacker-cdp", default="http://127.0.0.1:9222")
sp.add_argument("--victim-cdp", default="http://127.0.0.1:9333")
sp.add_argument("--open-url-if-empty", action="store_true", default=True, help="Attach mode: open --url if an attached browser has no tabs.")
sp.add_argument("--headless", action="store_true")
sp.add_argument("--keep-secrets", action="store_true", default=True, help="Store auth/cookie headers locally for verification evidence.")
sp.add_argument("--skip-capture", action="store_true", help="Skip browser capture and run the organism pipeline over existing data/input.")
sp.add_argument("--ui-auto", action="store_true", help="Run controlled UI automation inside the organism pipeline.")
sp.add_argument("--ui-level", type=int, default=None)
sp.add_argument("--ui-max-actions", type=int, default=None)

sp=sub.add_parser("unified", help="Run the canonical unified ALISX pipeline; no external mini-verifier required.")
sp.set_defaults(func=unified)
sp.add_argument("--profile", choices=["safe-passive", "safe-authenticated", "full-authorized-own-accounts", "benchmark", "regression"], default=None)
sp.add_argument("--mode", choices=["full", "dry-run"], default="full")
sp.add_argument("--input", default="data/input")
sp.add_argument("--reports", default="data/reports")
sp.add_argument("--evidence", default="data/evidence")
sp.add_argument("--decisions", default=None)
sp.add_argument("--seed-data", "--seed-data-dir", dest="seed_data", default="seed_data")
sp.add_argument("--target-url", default=None)

sp=sub.add_parser("benchmark", help="Benchmark commands: use `python scripts/alisx.py benchmark run`.")
bench_sub=sp.add_subparsers(required=True)
bench_run=bench_sub.add_parser("run")
def _benchmark_run(args):
    from alisx.cli import main as cli_main
    cli_main(["benchmark", "run"])
bench_run.set_defaults(func=_benchmark_run)

sp=sub.add_parser("report", help="Report commands: use `python scripts/alisx.py report build`.")
report_sub=sp.add_subparsers(required=True)
report_build=report_sub.add_parser("build")
report_build.add_argument("--decisions", default="data/reports/FINAL_DECISIONS.json")
report_build.add_argument("--reports", default="data/reports")
report_build.add_argument("--evidence", default="data/evidence")
def _report_build(args):
    from alisx.cli import main as cli_main
    cli_main(["report", "build", "--decisions", args.decisions, "--reports", args.reports, "--evidence", args.evidence])
report_build.set_defaults(func=_report_build)

sp=sub.add_parser("capture")
sp.set_defaults(func=capture)
sp.add_argument("--url", default=None, help="Target URL opened in both browser profiles. Target is ALISX_TARGET_URL from .env.")
sp.add_argument("--input", default="data/input")
sp.add_argument("--reports", default="data/reports")
sp.add_argument("--profiles", default="data/browser_profiles")
sp.add_argument("--min-score", type=int, default=60)
sp.add_argument("--headless", action="store_true")
sp.add_argument("--keep-secrets", action="store_true", help="Store auth/cookie headers in local envelopes. Default redacts secrets.")
sp.add_argument("--analyze-on-exit", action="store_true", help="Run NEXUS plan and active verify after Ctrl+C stops capture.")
sp.add_argument("--verify-top", type=int, default=20, help="How many high-value captured requests to verify after analysis.")
sp.add_argument("--wide-hunter", action="store_true", help="After capture, run wide multi-target proof checks automatically.")
sp.add_argument("--wide-top", type=int, default=80, help="How many wide-hunter target requests to test.")
sp.add_argument("--wide-min-score", type=int, default=25, help="Minimum target score for wide hunter.")
sp.add_argument("--precision-hunter", action="store_true", help="After capture, run six-layer precision hunter automatically.")
sp.add_argument("--precision-top", type=int, default=120, help="How many precision-hunter targets to test.")
sp.add_argument("--precision-min-score", type=int, default=25, help="Minimum target score for precision hunter.")
sp.add_argument("--guided-thinking", action="store_true", help="After analysis, generate deep guided proof cases with scenario/state explanations and safe manual checks.")
sp.add_argument("--guided-top", type=int, default=40, help="How many guided thinking cases to generate.")
sp.add_argument("--guided-min-score", type=int, default=25, help="Minimum score for guided thinking cases.")
sp.add_argument("--novice-mode", action="store_true", help="After analysis, generate beginner-first top cases in NOVICE_START_HERE.md.")
sp.add_argument("--novice-top", type=int, default=5, help="How many novice cases to keep.")
sp.add_argument("--novice-min-score", type=int, default=25, help="Minimum score for novice triage.")
sp.add_argument("--logic-fusion", action="store_true", help="After analysis, build scenario chains, state mutation plans, and adaptive retry cases.")
sp.add_argument("--logic-top", type=int, default=12, help="How many logic-fusion chains to keep.")
sp.add_argument("--ui-auto", action="store_true", help="After capture/analysis, run controlled UI automation to create fresh safe state.")
sp.add_argument("--ui-level", type=int, default=None, help="Override ALISX_UI_AUTOMATION_LEVEL for this run.")
sp.add_argument("--ui-max-actions", type=int, default=None, help="Override ALISX_UI_AUTO_MAX_ACTIONS for this run.")
sp.add_argument("--auto-attack", action="store_true", help="After analysis, run NEXUS auto-attack executor and generate proof files.")
sp.add_argument("--auto-attack-top", type=int, default=80, help="How many auto-attack targets to test.")
sp.add_argument("--auto-attack-min-score", type=int, default=25, help="Minimum score for auto-attack targets.")
sp.add_argument("--proofs", default="data/proofs", help="Directory for generated proof cases and PoC commands.")
sp.add_argument("--full-auto", action="store_true", help="After capture, run the complete automatic pipeline and proof generator.")
sp.add_argument("--full-auto-top", type=int, default=120, help="How many full-auto targets to process.")
sp.add_argument("--full-auto-min-score", type=int, default=25, help="Minimum score for full-auto targets.")
sp.add_argument("--chain-builder", action="store_true", help="After capture, build business-logic chains.")
sp.add_argument("--chain-top", type=int, default=40, help="How many business-logic chains to keep.")
sp.add_argument("--adaptive-planner", action="store_true", help="After capture, build adaptive attack plan from chains.")
sp.add_argument("--adaptive-top", type=int, default=30, help="How many adaptive plans to keep.")
sp.add_argument("--browser-agent", action="store_true", help="After capture, run safe browser action agent for fresh state coverage.")
sp.add_argument("--scenario-engine", action="store_true", help="After capture, build high-level business scenarios for chain/adaptive execution.")
sp.add_argument("--scenario-top", type=int, default=50, help="How many business scenarios to keep.")

sp=sub.add_parser("attach", help="Attach to already-open Chrome sessions over CDP ports, then capture traffic.")
sp.set_defaults(func=attach)
sp.add_argument("--attacker-cdp", default="http://127.0.0.1:9222", help="CDP endpoint for already-open attacker Chrome.")
sp.add_argument("--victim-cdp", default="http://127.0.0.1:9333", help="CDP endpoint for already-open victim Chrome.")
sp.add_argument("--url", default=None, help="Optional URL to open only if an attached context has no pages.")
sp.add_argument("--input", default="data/input")
sp.add_argument("--reports", default="data/reports")
sp.add_argument("--min-score", type=int, default=60)
sp.add_argument("--keep-secrets", action="store_true", help="Store auth/cookie headers in local envelopes. Default redacts secrets.")
sp.add_argument("--analyze-on-exit", action="store_true", help="Run NEXUS plan and active verify after Ctrl+C stops attach capture.")
sp.add_argument("--verify-top", type=int, default=20, help="How many high-value captured requests to verify after analysis.")
sp.add_argument("--wide-hunter", action="store_true", help="After capture, run wide multi-target proof checks automatically.")
sp.add_argument("--wide-top", type=int, default=80, help="How many wide-hunter target requests to test.")
sp.add_argument("--wide-min-score", type=int, default=25, help="Minimum target score for wide hunter.")
sp.add_argument("--open-url-if-empty", action="store_true", help="Open --url only if an attached browser has no tabs. Default: never navigate existing sessions.")
sp.add_argument("--precision-hunter", action="store_true", help="After capture, run six-layer precision hunter automatically.")
sp.add_argument("--precision-top", type=int, default=120, help="How many precision-hunter targets to test.")
sp.add_argument("--precision-min-score", type=int, default=25, help="Minimum target score for precision hunter.")
sp.add_argument("--guided-thinking", action="store_true", help="After analysis, generate deep guided proof cases with scenario/state explanations and safe manual checks.")
sp.add_argument("--guided-top", type=int, default=40, help="How many guided thinking cases to generate.")
sp.add_argument("--guided-min-score", type=int, default=25, help="Minimum score for guided thinking cases.")
sp.add_argument("--novice-mode", action="store_true", help="After analysis, generate beginner-first top cases in NOVICE_START_HERE.md.")
sp.add_argument("--novice-top", type=int, default=5, help="How many novice cases to keep.")
sp.add_argument("--novice-min-score", type=int, default=25, help="Minimum score for novice triage.")
sp.add_argument("--logic-fusion", action="store_true", help="After analysis, build scenario chains, state mutation plans, and adaptive retry cases.")
sp.add_argument("--logic-top", type=int, default=12, help="How many logic-fusion chains to keep.")
sp.add_argument("--ui-auto", action="store_true", help="After capture/analysis, run controlled UI automation to create fresh safe state.")
sp.add_argument("--ui-level", type=int, default=None, help="Override ALISX_UI_AUTOMATION_LEVEL for this run.")
sp.add_argument("--ui-max-actions", type=int, default=None, help="Override ALISX_UI_AUTO_MAX_ACTIONS for this run.")
sp.add_argument("--auto-attack", action="store_true", help="After analysis, run NEXUS auto-attack executor and generate proof files.")
sp.add_argument("--auto-attack-top", type=int, default=80, help="How many auto-attack targets to test.")
sp.add_argument("--auto-attack-min-score", type=int, default=25, help="Minimum score for auto-attack targets.")
sp.add_argument("--proofs", default="data/proofs", help="Directory for generated proof cases and PoC commands.")
sp.add_argument("--full-auto", action="store_true", help="After capture, run the complete automatic pipeline and proof generator.")
sp.add_argument("--full-auto-top", type=int, default=120, help="How many full-auto targets to process.")
sp.add_argument("--full-auto-min-score", type=int, default=25, help="Minimum score for full-auto targets.")
sp.add_argument("--chain-builder", action="store_true", help="After capture, build business-logic chains.")
sp.add_argument("--chain-top", type=int, default=60, help="How many business-logic chains to keep.")
sp.add_argument("--adaptive-planner", action="store_true", help="After capture, build adaptive attack plan from chains.")
sp.add_argument("--adaptive-top", type=int, default=50, help="How many adaptive plans to keep.")
sp.add_argument("--browser-agent", action="store_true", help="After capture, run safe browser action agent for fresh state coverage.")
sp.add_argument("--scenario-engine", action="store_true", help="After capture, build high-level business scenarios for chain/adaptive execution.")
sp.add_argument("--scenario-top", type=int, default=50, help="How many business scenarios to keep.")

def main(argv: list[str] | None = None) -> int:
    args = ap.parse_args(argv)
    _startup_cleanup_for_args(args)
    args.func(args)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
