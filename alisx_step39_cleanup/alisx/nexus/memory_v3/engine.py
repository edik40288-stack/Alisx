from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

from alisx.core.loader import load_dir

from .fingerprint_store import cache_profile_from_patterns, ingest_request_like
from .finding_history import ingest_finding_history
from .learning_ranker import build_learning_signals
from .feedback_loop import build_feedback_loop_v2, write_feedback
from .mutation_history import ingest_mutation_history
from .regression_detector import detect_regressions
from .target_memory import MemoryV3Result, TargetMemoryStore, KnownObject, endpoint_key


def _read_json(path: Path, default: Any) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return default


def _load_reports(reports_dir: Path) -> dict[str, Any]:
    mapping = {
        "differential": "DIFFERENTIAL_ENGINE.json",
        "mutation": "MUTATION_ENGINE.json",
        "proof": "PROOF_CORE_V3.json",
        "state_violation": "STATE_VIOLATIONS.json",
        "workflow": "WORKFLOW_STATE_MACHINE.json",
        "identity": "IDENTITY_LAB.json",
        "executor": "EXECUTION_RESULTS.json",
        "replay": "REPLAY_HARNESS.json",
        "object_tracker": "OBJECT_TRACKER.json",
        "threat_graph": "THREAT_GRAPH.json",
        "prioritization": "PRIORITIZATION_ENGINE.json",
        "browser_runtime": "BROWSER_RUNTIME.json",
        "unified_memory": "UNIFIED_MEMORY.json",
        "strategic_memory": "STRATEGIC_MEMORY.json",
    }
    return {k: _read_json(reports_dir / v, {}) for k, v in mapping.items()}


def _ingest_report_endpoints(store: TargetMemoryStore, reports: dict[str, Any]) -> None:
    graph = reports.get("threat_graph") or {}
    for node in graph.get("nodes", []) or []:
        if isinstance(node, dict) and node.get("kind") == "Endpoint":
            label = str(node.get("label") or "")
            ingest_request_like(store, {"endpoint": label, "method": "GET", "headers": {}, "body": node.get("properties") or {}}, source="THREAT_GRAPH.json")
    prio = reports.get("prioritization") or {}
    for dec in prio.get("decisions", []) or []:
        if not isinstance(dec, dict):
            continue
        target = dec.get("target") or {}
        ingest_request_like(store, {"endpoint": target.get("endpoint"), "method": target.get("method"), "headers": {}, "body": target}, source="PRIORITIZATION_ENGINE.json")
    object_tracker = reports.get("object_tracker") or {}
    for obj in object_tracker.get("objects", []) or []:
        if not isinstance(obj, dict):
            continue
        for endpoint in obj.get("endpoints") or []:
            ingest_request_like(store, {"endpoint": endpoint, "method": "GET", "headers": {}, "body": obj}, source="OBJECT_TRACKER.json")
        object_id = str(obj.get("object_id") or obj.get("object_key") or "")
        object_type = str(obj.get("object_type") or "object")
        endpoint_labels = obj.get("endpoints") or [""]
        for ep in endpoint_labels:
            try:
                key, _, _, _ = endpoint_key("GET", ep)
                if object_id:
                    store.add_object(KnownObject(object_id=object_id, object_type=object_type, endpoint_key=key, source="OBJECT_TRACKER.json", seen_at=0.0))
            except Exception:
                pass
    state_violation = reports.get("state_violation") or {}
    for finding in state_violation.get("findings", []) or []:
        if isinstance(finding, dict):
            ingest_request_like(store, {"endpoint": finding.get("endpoint"), "method": finding.get("method") or "GET", "headers": {}, "body": finding}, source="STATE_VIOLATIONS.json")
    for plan in state_violation.get("forbidden_transition_plans", []) or []:
        if isinstance(plan, dict):
            ingest_request_like(store, {"endpoint": plan.get("endpoint"), "method": plan.get("method") or "GET", "headers": {}, "body": plan}, source="STATE_VIOLATIONS.json")
    runtime = reports.get("browser_runtime") or {}
    for group in ("hidden_endpoints", "websocket_workflows", "frontend_routes", "frontend_auth_checks", "service_worker_signals", "source_map_signals"):
        for row in runtime.get(group, []) or []:
            if isinstance(row, dict):
                ev = row.get("evidence") or {}
                ingest_request_like(store, {"endpoint": row.get("related_endpoint") or ev.get("url") or row.get("summary"), "method": ev.get("method") or "GET", "headers": {}, "body": row}, source="BROWSER_RUNTIME.json")


def run_memory_v3(input_dir: str | Path = "data/input", reports_dir: str | Path = "data/reports", top: int = 500) -> MemoryV3Result:
    input_dir = Path(input_dir)
    reports_dir = Path(reports_dir)
    reports_dir.mkdir(parents=True, exist_ok=True)
    reports = _load_reports(reports_dir)
    store = TargetMemoryStore(reports_dir)
    try:
        reqs = load_dir(input_dir) if input_dir.exists() else []
        for req in reqs:
            ingest_request_like(store, req, source="capture")
        _ingest_report_endpoints(store, reports)
        working_mutations = ingest_mutation_history(store, reports.get("mutation") or {})
        rejected_findings, confirmed_findings = ingest_finding_history(store, reports)
        endpoints = store.endpoints(limit=max(top, 1000))
        patterns = store.response_patterns(limit=max(top * 3, 2000))
        histories = store.histories(limit=2000)
        regressions = detect_regressions(patterns, histories)
        learning_signals = build_learning_signals(endpoints, working_mutations, rejected_findings, confirmed_findings, regressions)
        feedback_loop = build_feedback_loop_v2(
            working_mutations=working_mutations,
            rejected_findings=rejected_findings,
            confirmed_findings=confirmed_findings,
            reports=reports,
        )
        timing_profiles = []
        cache_profiles = cache_profile_from_patterns(patterns)
        objects = store.objects(limit=top)
        roles = store.roles(limit=top)
        next_actions = _next_actions(learning_signals, regressions, rejected_findings, confirmed_findings)
        result = MemoryV3Result(
            generated_at=time.time(),
            layer="memory_v3",
            endpoint_count=len(endpoints),
            response_pattern_count=len(patterns),
            known_object_count=len(objects),
            known_role_count=len(roles),
            working_mutation_count=len(working_mutations),
            rejected_finding_count=len(rejected_findings),
            confirmed_finding_count=len(confirmed_findings),
            regression_count=len(regressions),
            learning_signal_count=len(learning_signals),
            endpoints=endpoints[:top],
            response_patterns=patterns[:top],
            known_objects=objects[:top],
            known_roles=roles[:top],
            timing_profiles=timing_profiles,
            cache_profiles=cache_profiles[:top],
            working_mutations=working_mutations[:top],
            rejected_findings=rejected_findings[:top],
            confirmed_findings=confirmed_findings[:top],
            regressions=regressions[:top],
            learning_signals=learning_signals[:top],
            feedback_loop=feedback_loop,
            next_best_actions=next_actions,
        )
        _write(result, reports_dir)
        write_feedback(feedback_loop, reports_dir)
        return result
    finally:
        store.close()


def _next_actions(signals: list[Any], regressions: list[dict[str, Any]], rejected: list[dict[str, Any]], confirmed: list[dict[str, Any]]) -> list[str]:
    actions: list[str] = []
    if signals:
        actions.append("Feed MEMORY_V3.learning_signals and MEMORY_FEEDBACK directives into Prioritization, Mutation budget, noise suppression and Replay count.")
    if regressions:
        actions.append("Re-check endpoints with regression signals before spending new mutation budget.")
    if len(rejected) > len(confirmed) * 3 and rejected:
        actions.append("Lower budget for repeatedly rejected endpoint families unless Differential or Workflow adds new evidence.")
    if confirmed:
        actions.append("Protect confirmed findings from duplicate re-testing; use them for regression checks and impact drift only.")
    if not actions:
        actions.append("No strong historical memory yet; run capture plus Differential/Workflow/Mutation/Proof to seed memory_v3.")
    return actions


def _write(result: MemoryV3Result, reports_dir: Path) -> None:
    data = result.to_dict()
    (reports_dir / "MEMORY_V3.json").write_text(json.dumps(data, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    lines = [
        "# ALIS X — Memory V3 / Continuous Learning", "",
        "Canonical target memory layer. Owns EndpointFingerprint, ResponsePattern, KnownObjects, KnownRoles, WorkingMutations, RejectedFindings, ConfirmedFindings, TimingProfiles and CacheProfiles.", "",
        f"- endpoints: **{result.endpoint_count}**",
        f"- response_patterns: **{result.response_pattern_count}**",
        f"- known_objects: **{result.known_object_count}**",
        f"- known_roles: **{result.known_role_count}**",
        f"- working_mutations: **{result.working_mutation_count}**",
        f"- rejected_findings: **{result.rejected_finding_count}**",
        f"- confirmed_findings: **{result.confirmed_finding_count}**",
        f"- regressions: **{result.regression_count}**",
        f"- learning_signals: **{result.learning_signal_count}**",
        "", "## Next best actions",
    ]
    lines += [f"- {x}" for x in result.next_best_actions]
    lines += ["", "## Top learning signals"]
    for sig in result.learning_signals[:80]:
        lines.append(f"- `{sig.signal_type}` conf={sig.confidence} `{sig.endpoint_key}` → {sig.recommended_action}; {sig.reason}")
    feedback = data.get("feedback_loop") or {}
    adaptive = feedback.get("adaptive_budget") or {}
    lines += ["", "## Learning Loop V2", f"- feedback directives: **{adaptive.get('directive_count', 0)}**"]
    for row in (adaptive.get("directives") or [])[:40]:
        lines.append(f"- `{row.get('endpoint_key')}` priority_delta={row.get('priority_delta')} noise_delta={row.get('noise_score_delta')} budget×{row.get('mutation_budget_multiplier')} replay={row.get('replay_count')}")
    lines += ["", "## Memory ownership rule", "- Do not re-implement target history in hunters. Consume `MEMORY_V3.json`, `MEMORY_FEEDBACK.json` and `TARGET_MEMORY.sqlite`."]
    (reports_dir / "MEMORY_V3.md").write_text("\n".join(lines), encoding="utf-8")
