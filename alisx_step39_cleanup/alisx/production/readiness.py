from __future__ import annotations

"""Production readiness scorecard for ALISX.

This is an audit/quality layer, not a verifier.  It makes the remaining
production constraints explicit so a run cannot look complete merely because it
produced reports.  The score separates structural roadmap coverage from runtime
proof: a dry-run can be roadmap-complete, but never production-proven.
"""

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping

from alisx.authority import CANONICAL_AUTHORITIES, PROHIBITED_DECISION_AUTHORITIES
from alisx.organism.quality_gates import REQUIRED_STAGE_ORDER

ROADMAP_STEPS = {
    "00_start_rules": ["docs/RUNBOOK.md"],
    "01_architecture_audit": ["docs/ARCHITECTURE.md"],
    "02_decision_contract": ["alisx/core/decision_contract.py"],
    "03_evidence_store": ["alisx/core/evidence_store.py", "alisx/evidence/store.py"],
    "04_scope_safety_gate": ["alisx/core/scope.py", "alisx/executor/safety_gate.py"],
    "05_unified_pipeline": ["alisx/pipeline/unified_pipeline.py"],
    "06_corpus_request_canonicalization": ["alisx/corpus/request_canonicalizer.py"],
    "07_replay_fidelity": ["alisx/executor/replay_fidelity.py", "alisx/executor/replay_kpi.py"],
    "08_graphql_operation_store": ["alisx/corpus/graphql_operation_store.py"],
    "09_surface_map": ["alisx/model/surface_map.py"],
    "10_entity_warehouse": ["alisx/model/entity_warehouse.py"],
    "11_state_capability_workflow_graph": ["alisx/model/state_capability_graph.py", "alisx/graph/capability_graph.py", "alisx/graph/workflow_graph.py", "alisx/graph/ownership_graph.py"],
    "12_noise_semantic_diff": ["alisx/core/noise_control.py", "alisx/model/semantic_diff_engine.py", "alisx/verification/scheduler.py"],
    "13_unified_executor": ["alisx/executor/unified_executor.py"],
    "14_decision_engine": ["alisx/decisions/decision_engine.py"],
    "15_authorization_engine": ["alisx/engines/authorization/engine.py"],
    "16_graphql_api_engine": ["alisx/engines/graphql_api/engine.py"],
    "17_workflow_engine": ["alisx/engines/workflow/engine.py"],
    "18_race_engine": ["alisx/engines/race/engine.py"],
    "19_session_auth_engine": ["alisx/engines/session_auth/engine.py"],
    "20_misconfiguration_engine": ["alisx/engines/misconfig/engine.py"],
    "21_cve_kev_engine": ["alisx/engines/cve_kev/engine.py", "alisx/data_sources/kev_loader.py"],
    "22_llm_security_engine": ["alisx/engines/llm_security/engine.py"],
    "23_frontend_client_trust_engine": ["alisx/engines/frontend_client_trust/engine.py"],
    "24_verification_orchestrator": ["alisx/verification/orchestrator.py"],
    "25_report_builder": ["alisx/reporting/report_builder.py"],
    "26_unified_cli_profiles_env": ["alisx/cli.py", "scripts/alisx.py", ".env.example"],
    "27_benchmark_arena": ["alisx/benchmark/arena.py"],
    "28_historical_regression_tests": ["tests/regression/test_historical_failures.py"],
    "29_quality_gates": ["alisx/organism/quality_gates.py"],
    "30_dead_code_cleanup": ["docs/DEPRECATED_MODULES.md", "alisx/legacy_redirect.py"],
    "31_operator_ux": ["alisx/operator_ux.py"],
}

CANONICAL_IMPORT_FORBIDDEN_PREFIXES = (
    "from alisx.nexus",
    "import alisx.nexus",
)
CANONICAL_SCAN_DIRS = ("alisx/pipeline", "alisx/decisions", "alisx/executor", "alisx/verification", "alisx/reporting")


@dataclass(frozen=True)
class ReadinessIssue:
    code: str
    severity: str
    message: str

    def to_dict(self) -> dict[str, str]:
        return {"code": self.code, "severity": self.severity, "message": self.message}


@dataclass(frozen=True)
class ReadinessReport:
    roadmap_coverage: float
    structural_score: float
    runtime_score: float
    overall_score: float
    production_proven: bool
    passed_steps: list[str] = field(default_factory=list)
    missing_steps: dict[str, list[str]] = field(default_factory=dict)
    issues: list[ReadinessIssue] = field(default_factory=list)
    canonical_authorities: dict[str, str] = field(default_factory=dict)
    runtime_metrics: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "roadmap_coverage": round(self.roadmap_coverage, 6),
            "structural_score": round(self.structural_score, 6),
            "runtime_score": round(self.runtime_score, 6),
            "overall_score": round(self.overall_score, 6),
            "production_proven": self.production_proven,
            "passed_steps": list(self.passed_steps),
            "missing_steps": {k: list(v) for k, v in self.missing_steps.items()},
            "issues": [i.to_dict() for i in self.issues],
            "canonical_authorities": dict(self.canonical_authorities),
            "runtime_metrics": dict(self.runtime_metrics),
            "note": "100 structural roadmap coverage is not the same as production proof on real targets.",
        }


def evaluate_readiness(*, project_root: str | Path = ".", pipeline_result: Any = None, metrics: Mapping[str, Any] | None = None) -> ReadinessReport:
    root = Path(project_root)
    metric_map = dict(metrics or getattr(pipeline_result, "metrics", {}) or {})
    passed, missing = _roadmap_files(root)
    issues: list[ReadinessIssue] = []
    issues.extend(_canonical_import_issues(root))
    issues.extend(_authority_issues())
    issues.extend(_runtime_issues(metric_map))
    issues.extend(_stage_order_issues(pipeline_result))

    roadmap_coverage = len(passed) / len(ROADMAP_STEPS) if ROADMAP_STEPS else 0.0
    structural_penalty = sum(0.03 for issue in issues if issue.severity == "error") + sum(0.01 for issue in issues if issue.severity == "warning")
    structural_score = max(0.0, min(1.0, roadmap_coverage - structural_penalty))
    runtime_score = _runtime_score(metric_map)
    # Overall stays honest: runtime score matters, but structural completeness is the main roadmap objective.
    overall_score = max(0.0, min(1.0, structural_score * 0.70 + runtime_score * 0.30))
    production_proven = bool(structural_score >= 0.99 and runtime_score >= 0.95 and not any(i.severity == "error" for i in issues))
    return ReadinessReport(
        roadmap_coverage=roadmap_coverage,
        structural_score=structural_score,
        runtime_score=runtime_score,
        overall_score=overall_score,
        production_proven=production_proven,
        passed_steps=passed,
        missing_steps=missing,
        issues=issues,
        canonical_authorities=dict(CANONICAL_AUTHORITIES),
        runtime_metrics=metric_map,
    )


def _roadmap_files(root: Path) -> tuple[list[str], dict[str, list[str]]]:
    passed: list[str] = []
    missing: dict[str, list[str]] = {}
    for step, rels in ROADMAP_STEPS.items():
        absent = [rel for rel in rels if not (root / rel).exists()]
        if absent:
            missing[step] = absent
        else:
            passed.append(step)
    return passed, missing


def _canonical_import_issues(root: Path) -> list[ReadinessIssue]:
    issues: list[ReadinessIssue] = []
    for scan_dir in CANONICAL_SCAN_DIRS:
        base = root / scan_dir
        if not base.exists():
            issues.append(ReadinessIssue("canonical_dir_missing", "error", scan_dir))
            continue
        for path in base.rglob("*.py"):
            text = path.read_text(encoding="utf-8", errors="ignore")
            for bad in CANONICAL_IMPORT_FORBIDDEN_PREFIXES:
                if bad in text:
                    issues.append(ReadinessIssue("legacy_import_in_canonical_layer", "error", str(path.relative_to(root))))
    return issues


def _authority_issues() -> list[ReadinessIssue]:
    issues: list[ReadinessIssue] = []
    required = {"final_decision", "execution", "safety_gate", "pipeline", "reporting"}
    missing = sorted(required - set(CANONICAL_AUTHORITIES))
    for name in missing:
        issues.append(ReadinessIssue("authority_missing", "error", name))
    if any("decisions.decision_engine" in item for item in PROHIBITED_DECISION_AUTHORITIES):
        issues.append(ReadinessIssue("prohibited_authority_points_to_canonical", "error", "DecisionEngine must not be prohibited"))
    return issues


def _runtime_issues(metrics: Mapping[str, Any]) -> list[ReadinessIssue]:
    issues: list[ReadinessIssue] = []
    qg = str(metrics.get("quality_gate_status") or "").upper()
    if qg and qg not in {"PASS", "PASS_LIVE"}:
        issues.append(ReadinessIssue("quality_gate_not_live_passed", "warning", qg))
    if _num(metrics.get("confirmed_count")) > 0 and _num(metrics.get("evidence_ref_count")) <= 0:
        issues.append(ReadinessIssue("confirmed_without_evidence_metric", "error", "confirmed_count>0 but evidence_ref_count missing/zero"))
    if _num(metrics.get("execution_attempt_count")) > 0 and _num(metrics.get("requests_executed")) <= 0:
        issues.append(ReadinessIssue("execution_attempts_without_execution", "error", "execution attempts exist but zero executed"))
    return issues


def _stage_order_issues(pipeline_result: Any) -> list[ReadinessIssue]:
    if not pipeline_result:
        return []
    names = [getattr(stage, "name", "") for stage in getattr(pipeline_result, "stages", [])]
    if names and names != REQUIRED_STAGE_ORDER:
        return [ReadinessIssue("stage_order_not_canonical", "error", ",".join(names))]
    return []


def _runtime_score(metrics: Mapping[str, Any]) -> float:
    # No live execution means structurally complete but not production-proven.
    if not metrics:
        return 0.50
    replay = _num(metrics.get("orchestrator_replay_stability"), metrics.get("replay_stability"), default=0.0)
    execution = _num(metrics.get("orchestrator_execution_success"), metrics.get("execution_success"), default=0.0)
    refuted = _num(metrics.get("orchestrator_refuted_accuracy"), metrics.get("refuted_accuracy"), default=0.0)
    attempts = _num(metrics.get("execution_attempt_count"), metrics.get("orchestrator_execution_attempt_count"), default=0.0)
    if attempts <= 0:
        return 0.60
    return max(0.0, min(1.0, replay * 0.45 + execution * 0.35 + refuted * 0.20))


def _num(*values: Any, default: float = 0.0) -> float:
    for value in values:
        if value is None:
            continue
        try:
            return float(value)
        except Exception:
            continue
    return default
