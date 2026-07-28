from __future__ import annotations

from .auth import build_base_headers
from .comparator import compare_response, finding_from_anomalies
from .config import Stage2Config
from .exporter import Stage2Exporter
from .loader import load_stage1_context
from .util import json_load
from .mutations import generate_mutations
from .replay import ReplayEngine
from .request_builder import build_request, concrete_url, refresh_csrf_for_endpoint
from .selector import rank_and_filter_endpoints
from .safety import SafetyPolicy
from .models import MutationResult, Param
from .workflow import annotate_endpoint_dependencies, build_workflows
from .pro_team_v5 import run_pro_team
from .professional import run_professional_v6
from .professional.workflow_ingest import load_captured_workflow_endpoints
from .professional.real_matrix_v9 import run_professional_real_matrix_v9
from .env import env_bool


def _augment_params_from_response(ep, response):
    if not response or not response.body_sample:
        return
    import json, re
    ROLE_RE = re.compile(r"role|access.?level|permission|privilege|user.?type|account.?type|group|acl|scope", re.I)
    try:
        data = json.loads(response.body_sample)
    except Exception:
        return
    seen = {(p.name, p.location) for p in ep.params}
    def walk(obj, prefix=""):
        if isinstance(obj, dict):
            for k, v in obj.items():
                name = str(k)
                if ROLE_RE.search(name) and (name, "body") not in seen:
                    t = "Integer" if isinstance(v, int) else "Boolean" if isinstance(v, bool) else "Array" if isinstance(v, list) else "Object" if isinstance(v, dict) else "String"
                    ep.params.append(Param(name=name, location="body", type=t, required="unknown", example=v, source="response_role_inference"))
                    seen.add((name, "body"))
                walk(v, name)
        elif isinstance(obj, list):
            for item in obj[:3]:
                walk(item, prefix)
    walk(data)

def _endpoint_by_id(endpoints):
    return {e.id: e for e in endpoints}

def _run_workflow_setup(ep, endpoint_map, ctx, headers, policy, replay, config, summary):
    setup = []
    setup_methods = set(config.workflow_setup_allowed_methods)
    for dep_id in ep.potential_dependencies[: config.max_mutations_per_endpoint]:
        dep = endpoint_map.get(dep_id)
        if not dep or dep.id == ep.id:
            continue
        if dep.method.upper() not in setup_methods:
            setup.append({"endpoint_id": dep.id, "skipped": True, "reason": "workflow_setup_method_not_allowed_by_env"})
            continue
        url = concrete_url(dep, ctx)
        dec = policy.endpoint_allowed_for_baseline(dep, url)
        if dec.allowed:
            spec = build_request(dep, ctx, headers, config=config)
            res = replay.send(spec)
            summary["workflow_setup_requests"] = summary.get("workflow_setup_requests", 0) + 1
            setup.append({"endpoint_id": dep.id, "status": res.status, "error": res.error})
        else:
            setup.append({"endpoint_id": dep.id, "skipped": True, "reason": dec.reason})
    ep.metadata["workflow_setup_executed"] = setup

def _sensitivity_oracle(ep, ctx, headers, replay, config):
    if not config.sensitivity_oracle or ep.method.upper() not in set(config.sensitivity_oracle_methods):
        return "unknown"
    id_params = [p for p in ep.params if p.location in {"path", "query"} and ("id" in p.name.lower() or "uuid" in p.name.lower())]
    if not id_params:
        return "unknown"
    from .models import Mutation
    mut = Mutation(id="sensitivity_oracle", endpoint_id=ep.id, mutation_type="id_substitution", parameter=id_params[0].name, location=id_params[0].location, original_value=id_params[0].example, mutated_value=config.sensitivity_oracle_probe_value, executable=True, reason="sensitivity oracle controlled by .env")
    spec = build_request(ep, ctx, headers, mut, config=config)
    res = replay.send(spec)
    if res.status in config.access_denied_statuses:
        return "private_high"
    if res.status in config.success_statuses:
        return "public_or_weakly_private"
    return "private_low"

def _proof_replay(baseline_spec, mutated_spec, replay, config):
    if not baseline_spec or not mutated_spec or config.proof_replay_count <= 0:
        return {"stable": False, "runs": 0, "reason": "proof_replay_disabled_or_missing_specs"}
    pairs = []
    for _ in range(config.proof_replay_count):
        b = replay.send(baseline_spec)
        m = replay.send(mutated_spec)
        pairs.append({"baseline_status": b.status, "mutated_status": m.status, "baseline_hash": b.body_sha256, "mutated_hash": m.body_sha256})
    stable = len({(x["baseline_status"], x["mutated_status"]) for x in pairs}) == 1
    return {"stable": stable, "runs": len(pairs), "pairs": pairs}

def run_stage2(config: Stage2Config) -> dict:
    config.validate()
    if config.context_path.exists():
        ctx, endpoints, edges = load_stage1_context(config.context_path)
    else:
        ctx, endpoints, edges = {"target_url": "", "target_origin": ""}, [], []
    captured_endpoints = load_captured_workflow_endpoints(config)
    if captured_endpoints:
        existing_ids = {e.id for e in endpoints}
        endpoints = captured_endpoints + [e for e in endpoints if e.id not in existing_ids]
        ctx["captured_workflow_endpoints"] = len(captured_endpoints)
    if config.session_state_path and config.session_state_path.exists():
        session = json_load(config.session_state_path)
        ctx["session_state"] = session
        if isinstance(session, dict):
            ctx["csrf_mapping"] = session.get("csrf_mapping", {})
    endpoints, ranking_summary = rank_and_filter_endpoints(endpoints, config)
    endpoints = endpoints[: config.max_endpoints]
    annotate_endpoint_dependencies(endpoints, edges)
    workflows = build_workflows(edges, endpoints)
    endpoint_map = _endpoint_by_id(endpoints)
    headers = build_base_headers(config)
    policy = SafetyPolicy(config)
    replay = ReplayEngine(config)
    exporter = Stage2Exporter(config)

    summary = {
        "endpoints_loaded": len(endpoints),
        "edges_loaded": len(edges),
        "workflows_detected": len(workflows),
        "endpoints_considered": 0,
        "baseline_executed": 0,
        "baseline_skipped": 0,
        "mutations_generated": 0,
        "mutations_executed": 0,
        "mutations_plan_only": 0,
        "findings": 0,
        "pocs_generated": 0,
        "requests_sent": 0,
        "rate_limit_events": 0,
        "workflow_setup_requests": 0,
        "proof_replay_runs": 0,
        "csrf_refreshes": 0,
        "endpoint_ranking": ranking_summary,
        "endpoint_processing_errors": 0,
        "mutation_type_counts": {},
        "finding_type_counts": {},
    }


    if env_bool("ALISX_PROFESSIONAL_REAL_MATRIX_V9_ENABLED", True):
        v9_summary = run_professional_real_matrix_v9(config)
        summary["professional_real_matrix_v9"] = v9_summary
        summary["professional_v9_findings"] = v9_summary.get("findings", 0)
        summary["professional_v9_verified_findings"] = v9_summary.get("verified_findings", 0)
        summary["professional_v9_checks_executed"] = v9_summary.get("checks_executed", 0)
        summary["professional_v9_selected_targets"] = v9_summary.get("selected_targets", 0)
        summary["professional_v9_quality_gate"] = v9_summary.get("quality_gate", {})
        if env_bool("ALISX_PROFESSIONAL_REAL_MATRIX_V9_REPLACE_STAGE2", True):
            summary["requests_sent"] = v9_summary.get("requests_sent", 0)
            summary["rate_limit_events"] = 0
            exporter.finalize(summary)
            return summary

    if env_bool("ALISX_PROFESSIONAL_V6_ENABLED", True):
        pro6_summary = run_professional_v6(config, ctx, endpoints, edges)
        summary["professional_v6"] = pro6_summary
        summary["professional_v6_findings"] = pro6_summary.get("findings", 0)
        summary["professional_v6_verified_findings"] = pro6_summary.get("verified_findings", 0)
        summary["professional_v6_checks_executed"] = pro6_summary.get("checks_executed", 0)
        summary["professional_v6_selected_targets"] = pro6_summary.get("selected_targets", 0)
        if env_bool("ALISX_PROFESSIONAL_V6_REPLACE_LEGACY_STAGE2", True):
            summary["requests_sent"] = pro6_summary.get("requests_sent", 0)
            summary["rate_limit_events"] = pro6_summary.get("rate_limit_events", 0)
            exporter.finalize(summary)
            return summary

    if env_bool("ALISX_PRO_TEAM_ENABLED", False):
        pro_summary = run_pro_team(config, ctx, endpoints, edges)
        summary["pro_team"] = pro_summary
        summary["pro_team_findings"] = pro_summary.get("findings", 0)
        summary["pro_team_checks_executed"] = pro_summary.get("checks_executed", 0)
        summary["pro_team_selected_targets"] = (pro_summary.get("selector") or {}).get("selected_targets", 0)
        if env_bool("ALISX_PRO_TEAM_REPLACE_LEGACY_STAGE2", True):
            summary["requests_sent"] = pro_summary.get("requests_sent", 0)
            summary["rate_limit_events"] = pro_summary.get("rate_limit_events", 0)
            exporter.finalize(summary)
            return summary

    for ep in endpoints:
        summary["endpoints_considered"] += 1
        url = concrete_url(ep, ctx)
        decision = policy.endpoint_allowed_for_baseline(ep, url)
        baseline = None
        baseline_spec = None
        if decision.allowed and config.mode != "plan_only":
            _run_workflow_setup(ep, endpoint_map, ctx, headers, policy, replay, config, summary)
            baseline_spec = build_request(ep, ctx, headers, config=config)
            baseline = replay.send(baseline_spec)
            if baseline.error == "requires_fresh_csrf" and config.refresh_csrf_before_mutation:
                if refresh_csrf_for_endpoint(ep, ctx, headers, replay, config=config):
                    summary["csrf_refreshes"] += 1
                    baseline_spec = build_request(ep, ctx, headers, config=config)
                    baseline = replay.send(baseline_spec)
            ep.sensitivity = _sensitivity_oracle(ep, ctx, headers, replay, config)
            _augment_params_from_response(ep, baseline)
            summary["baseline_executed"] += 1
        else:
            summary["baseline_skipped"] += 1

        mutations = generate_mutations(ep, config)
        for mut in mutations:
            summary["mutations_generated"] += 1
            summary["mutation_type_counts"][mut.mutation_type] = summary["mutation_type_counts"].get(mut.mutation_type, 0) + 1
            exporter.write_mutation(mut)
            mdecision = policy.mutation_allowed(mut, ep, url)
            mutated = None
            mutated_spec = None
            anomalies = []
            finding = None
            poc = None
            if baseline is not None and mdecision.allowed and config.mode != "plan_only":
                mutated_spec = build_request(ep, ctx, headers, mut, config=config)
                mutated = replay.send(mutated_spec)
                summary["mutations_executed"] += 1
                anomalies = compare_response(baseline, mutated, mut, config)
                finding = finding_from_anomalies(ep.id, mut, anomalies)
                if finding:
                    summary["findings"] += 1
                    poc = exporter.write_poc(finding.get("mutation_id", mut.id), baseline_spec, mutated_spec)
                    proof = _proof_replay(baseline_spec, mutated_spec, replay, config)
                    summary["proof_replay_runs"] += proof.get("runs", 0)
                    finding["proof_replay"] = proof
                    finding["sensitivity"] = ep.sensitivity
                    if ep.sensitivity.startswith("public") and finding.get("confidence") != "strong_candidate":
                        finding["confidence"] = "low_public_oracle"
                    elif proof.get("stable"):
                        finding["confidence"] = "reproducible_candidate"
                    if poc:
                        finding["poc"] = poc
                        summary["pocs_generated"] += 1
                    for a in finding.get("anomalies", []) if isinstance(finding, dict) else []:
                        t = str(a.get("type") or "unknown")
                        summary["finding_type_counts"][t] = summary["finding_type_counts"].get(t, 0) + 1
                    exporter.write_finding(finding)
            else:
                summary["mutations_plan_only"] += 1
                anomalies = [{"type": "not_executed", "reason": mdecision.reason}]
            result = MutationResult(mutation=mut, baseline=baseline, mutated=mutated, anomalies=anomalies, finding=finding, poc=poc)
            exporter.write_result(result)
    summary["requests_sent"] = replay.requests_sent
    summary["rate_limit_events"] = len(replay.rate_limit_events)
    exporter.finalize(summary)
    return summary
