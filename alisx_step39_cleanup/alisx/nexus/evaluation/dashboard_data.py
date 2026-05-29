from __future__ import annotations

import json
import re
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from .metrics_model import CoverageMetrics, EvaluationDashboard, FindingMetrics, MutationReplayProofMetrics, RoleObjectMetrics, pct
from .run_comparator import compare_with_previous

REPORT_ALIASES = {
    "recon": "RECON_SURFACE.json",
    "threat_graph": "THREAT_GRAPH.json",
    "workflow": "WORKFLOW_STATE_MACHINE.json",
    "identity": "IDENTITY_LAB.json",
    "object_tracker": "OBJECT_TRACKER.json",
    "mutation": "MUTATION_ENGINE.json",
    "executor": "EXECUTION_RESULTS.json",
    "replay": "REPLAY_HARNESS.json",
    "proof": "PROOF_CORE_V3.json",
    "differential": "DIFFERENTIAL_ENGINE.json",
    "memory": "MEMORY_V3.json",
    "memory_feedback": "MEMORY_FEEDBACK.json",
}


def build_dashboard(input_dir: str | Path, reports_dir: str | Path, top: int = 200) -> EvaluationDashboard:
    input_dir = Path(input_dir); reports_dir = Path(reports_dir)
    reports = _load_reports(reports_dir)
    captured = _captured_endpoints(input_dir)
    coverage = _coverage(captured, reports)
    findings = _findings(reports)
    role_object = _role_object(reports, captured)
    mrp = _mutation_replay_proof(reports)
    score = _health_score(coverage, findings, role_object, mrp)
    dashboard = EvaluationDashboard(
        generated_at=time.time(),
        coverage=coverage,
        findings=findings,
        role_object=role_object,
        mutation_replay_proof=mrp,
        health_score=score,
        health_grade=_grade(score),
        bottlenecks=_bottlenecks(coverage, findings, role_object, mrp),
        recommendations=_recommendations(coverage, findings, role_object, mrp),
        source_reports=[name for name, fname in REPORT_ALIASES.items() if (reports_dir / fname).exists()],
    )
    current = dashboard.to_dict()
    dashboard.comparison = compare_with_previous(reports_dir, current)
    return dashboard


def _load_reports(reports_dir: Path) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, filename in REPORT_ALIASES.items():
        path = reports_dir / filename
        if not path.exists():
            continue
        try:
            out[key] = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            out[key] = {}
    return out


def _captured_endpoints(input_dir: Path) -> set[str]:
    endpoints: set[str] = set()
    if not input_dir.exists():
        return endpoints
    for path in input_dir.rglob("*.json"):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            continue
        for item in _iter_items(data):
            url = item.get("url") or item.get("endpoint") or item.get("request_url")
            method = item.get("method") or "GET"
            if url:
                endpoints.add(_endpoint_key(str(method), str(url)))
    return endpoints


def _iter_items(data: Any):
    if isinstance(data, dict):
        if any(k in data for k in ("url", "endpoint", "request_url")):
            yield data
        for v in data.values():
            yield from _iter_items(v)
    elif isinstance(data, list):
        for x in data:
            yield from _iter_items(x)


def _endpoint_key(method: str, url: str) -> str:
    method = str(method or "GET").upper()
    parsed = urlparse(url)
    if parsed.netloc:
        path = parsed.path or "/"
        base = f"{parsed.netloc}{path}"
    else:
        base = url
    base = re.sub(r"/[0-9a-fA-F]{8}-[0-9a-fA-F-]{27,36}", "/{uuid}", base)
    base = re.sub(r"/\d{4,}", "/{num}", base)
    return f"{method} {base}"


def _count_list(data: dict[str, Any], *keys: str) -> int:
    for key in keys:
        value = data.get(key) if isinstance(data, dict) else None
        if isinstance(value, list):
            return len(value)
        if isinstance(value, dict):
            return len(value)
    return 0


def _coverage(captured: set[str], reports: dict[str, Any]) -> CoverageMetrics:
    recon = reports.get("recon") or {}
    graph = reports.get("threat_graph") or {}
    workflow = reports.get("workflow") or {}
    surface_assets = _count_list(recon, "surface_assets", "assets", "results")
    graph_endpoints = sum(1 for n in graph.get("nodes", []) or [] if isinstance(n, dict) and n.get("kind") == "Endpoint")
    workflow_actions = _count_list(workflow, "scenario_steps", "workflow_scenario_steps", "actions", "workflow_actions", "transitions")
    endpoint_seen = max(surface_assets, graph_endpoints, len(captured))
    return CoverageMetrics(
        captured_endpoints=len(captured),
        surface_assets=surface_assets,
        threat_graph_endpoints=graph_endpoints,
        workflow_actions=workflow_actions,
        endpoint_coverage_percent=pct(max(surface_assets, graph_endpoints), max(1, len(captured))),
        workflow_coverage_percent=pct(workflow_actions, max(1, endpoint_seen)),
    )


def _findings(reports: dict[str, Any]) -> FindingMetrics:
    proof = reports.get("proof") or {}
    confirmed = _count_list(proof, "confirmed_contracts", "confirmed_findings")
    rejected = _count_list(proof, "rejected_incomplete_contracts", "rejected_findings")
    replay = reports.get("replay") or {}
    unstable = int(replay.get("failed_count") or 0) if isinstance(replay, dict) else 0
    false_positive_estimate = rejected + unstable
    total = confirmed + rejected
    return FindingMetrics(
        confirmed_findings=confirmed,
        rejected_findings=rejected,
        false_positive_estimate=false_positive_estimate,
        confirmation_rate_percent=pct(confirmed, total),
        rejection_rate_percent=pct(rejected, total),
    )


def _role_object(reports: dict[str, Any], captured: set[str]) -> RoleObjectMetrics:
    identity = reports.get("identity") or {}
    obj = reports.get("object_tracker") or {}
    actors = _count_list(identity, "actor_profiles", "actors", "accounts")
    roles = _count_list(identity, "role_catalog", "roles")
    sessions = _count_list(identity, "session_store", "sessions")
    tracked = _count_list(obj, "tracked_objects", "objects")
    ownership = _count_list(obj, "ownership_links", "ownership_map")
    visibility = _count_list(obj, "visibility_matrix", "visibility_rows")
    return RoleObjectMetrics(
        actors=actors,
        roles=roles,
        sessions=sessions,
        tracked_objects=tracked,
        ownership_links=ownership,
        visibility_rows=visibility,
        role_coverage_percent=pct(max(actors, roles), 9),
        object_coverage_percent=pct(tracked, max(1, len(captured))),
    )


def _mutation_replay_proof(reports: dict[str, Any]) -> MutationReplayProofMetrics:
    mutation = reports.get("mutation") or {}
    executor = reports.get("executor") or {}
    replay = reports.get("replay") or {}
    proof = reports.get("proof") or {}
    candidates = _count_list(mutation, "candidates", "mutation_candidates")
    results = executor.get("results", []) if isinstance(executor, dict) else []
    allowed = sum(1 for r in results if isinstance(r, dict) and (r.get("guard_allowed") is True or str(r.get("status", "")).upper().endswith("APPROVED") or str(r.get("status", "")).upper() in {"EXECUTED", "LIVE_EXECUTED"}))
    replay_cases = int(replay.get("case_count") or _count_list(replay, "cases")) if isinstance(replay, dict) else 0
    replay_stable = int(replay.get("stable_count") or 0) if isinstance(replay, dict) else 0
    contracts = _count_list(proof, "contracts", "proof_contracts")
    confirmed = _count_list(proof, "confirmed_contracts", "confirmed_findings")
    if contracts == 0:
        contracts = confirmed + _count_list(proof, "rejected_incomplete_contracts")
    return MutationReplayProofMetrics(
        mutation_candidates=candidates,
        execution_results=len(results) if isinstance(results, list) else 0,
        execution_allowed=allowed,
        mutation_success_rate_percent=pct(allowed, candidates),
        replay_cases=replay_cases,
        replay_stable=replay_stable,
        replay_stability_percent=pct(replay_stable, replay_cases),
        proof_contracts=contracts,
        proof_complete=confirmed,
        proof_completeness_percent=pct(confirmed, contracts),
    )


def _health_score(c: CoverageMetrics, f: FindingMetrics, ro: RoleObjectMetrics, mrp: MutationReplayProofMetrics) -> float:
    score = (
        c.endpoint_coverage_percent * 0.15
        + c.workflow_coverage_percent * 0.15
        + ro.role_coverage_percent * 0.10
        + ro.object_coverage_percent * 0.10
        + mrp.mutation_success_rate_percent * 0.15
        + mrp.replay_stability_percent * 0.15
        + mrp.proof_completeness_percent * 0.20
    )
    if f.rejected_findings > f.confirmed_findings and f.rejected_findings > 0:
        score -= min(15.0, f.rejected_findings * 1.5)
    return round(max(0.0, min(100.0, score)), 2)


def _grade(score: float) -> str:
    if score >= 90: return "excellent"
    if score >= 75: return "strong"
    if score >= 55: return "developing"
    if score >= 35: return "weak"
    return "insufficient_data"


def _bottlenecks(c: CoverageMetrics, f: FindingMetrics, ro: RoleObjectMetrics, mrp: MutationReplayProofMetrics) -> list[str]:
    out = []
    if c.endpoint_coverage_percent < 50: out.append("endpoint coverage is low")
    if c.workflow_coverage_percent < 40: out.append("workflow coverage is low")
    if ro.role_coverage_percent < 50: out.append("role coverage is low")
    if ro.object_coverage_percent < 40: out.append("object coverage is low")
    if mrp.mutation_success_rate_percent < 20 and mrp.mutation_candidates: out.append("mutation plans are not becoming guarded execution results")
    if mrp.replay_stability_percent < 50 and mrp.replay_cases: out.append("replay stability is weak")
    if mrp.proof_completeness_percent < 50 and mrp.proof_contracts: out.append("proof completeness is weak")
    if f.rejected_findings > f.confirmed_findings and f.rejected_findings: out.append("rejected findings exceed confirmed findings")
    return out


def _recommendations(c: CoverageMetrics, f: FindingMetrics, ro: RoleObjectMetrics, mrp: MutationReplayProofMetrics) -> list[str]:
    rec = []
    if "endpoint coverage is low" in _bottlenecks(c, f, ro, mrp): rec.append("increase recon/browser/runtime input coverage before adding new mutation families")
    if "workflow coverage is low" in _bottlenecks(c, f, ro, mrp): rec.append("record longer multi-step scenarios with actor and object context")
    if ro.role_coverage_percent < 50: rec.append("add more actor profiles in identity_lab: attacker, victim, member, owner, invited, expired, billing-limited")
    if ro.object_coverage_percent < 40: rec.append("feed object_tracker richer response bodies so ownership and visibility matrices can grow")
    if mrp.mutation_success_rate_percent < 20 and mrp.mutation_candidates: rec.append("inspect guarded_executor blocks and adjust scope/budget only where justified")
    if mrp.replay_stability_percent < 50 and mrp.replay_cases: rec.append("prioritize stable replayable cases before proof promotion")
    if mrp.proof_completeness_percent < 50 and mrp.proof_contracts: rec.append("require baseline, mutation, observed difference, state impact and replay proof for each promoted finding")
    if not rec: rec.append("continue measuring trends across runs; no critical metric bottleneck detected")
    return rec[:8]
