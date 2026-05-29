from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


def pct(numerator: float, denominator: float) -> float:
    if denominator <= 0:
        return 0.0
    return round((float(numerator) / float(denominator)) * 100.0, 2)


@dataclass
class CoverageMetrics:
    captured_endpoints: int = 0
    surface_assets: int = 0
    threat_graph_endpoints: int = 0
    workflow_actions: int = 0
    endpoint_coverage_percent: float = 0.0
    workflow_coverage_percent: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class FindingMetrics:
    confirmed_findings: int = 0
    rejected_findings: int = 0
    false_positive_estimate: int = 0
    confirmation_rate_percent: float = 0.0
    rejection_rate_percent: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class RoleObjectMetrics:
    actors: int = 0
    roles: int = 0
    sessions: int = 0
    tracked_objects: int = 0
    ownership_links: int = 0
    visibility_rows: int = 0
    role_coverage_percent: float = 0.0
    object_coverage_percent: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class MutationReplayProofMetrics:
    mutation_candidates: int = 0
    execution_results: int = 0
    execution_allowed: int = 0
    mutation_success_rate_percent: float = 0.0
    replay_cases: int = 0
    replay_stable: int = 0
    replay_stability_percent: float = 0.0
    proof_contracts: int = 0
    proof_complete: int = 0
    proof_completeness_percent: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class EvaluationDashboard:
    generated_at: float
    layer: str = "evaluation_dashboard"
    coverage: CoverageMetrics = field(default_factory=CoverageMetrics)
    findings: FindingMetrics = field(default_factory=FindingMetrics)
    role_object: RoleObjectMetrics = field(default_factory=RoleObjectMetrics)
    mutation_replay_proof: MutationReplayProofMetrics = field(default_factory=MutationReplayProofMetrics)
    health_score: float = 0.0
    health_grade: str = "unknown"
    bottlenecks: list[str] = field(default_factory=list)
    recommendations: list[str] = field(default_factory=list)
    comparison: dict[str, Any] = field(default_factory=dict)
    source_reports: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "generated_at": self.generated_at,
            "layer": self.layer,
            "coverage": self.coverage.to_dict(),
            "findings": self.findings.to_dict(),
            "role_object": self.role_object.to_dict(),
            "mutation_replay_proof": self.mutation_replay_proof.to_dict(),
            "health_score": self.health_score,
            "health_grade": self.health_grade,
            "bottlenecks": self.bottlenecks,
            "recommendations": self.recommendations,
            "comparison": self.comparison,
            "source_reports": self.source_reports,
        }
