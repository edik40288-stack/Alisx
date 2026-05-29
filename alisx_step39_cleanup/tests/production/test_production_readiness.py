from __future__ import annotations

from pathlib import Path

from alisx.legacy_guard import assert_no_legacy_imports, scan_legacy_imports
from alisx.production.readiness import ROADMAP_STEPS, evaluate_readiness


def test_roadmap_structural_coverage_is_complete():
    report = evaluate_readiness(project_root=Path.cwd())
    assert not report.missing_steps
    assert report.roadmap_coverage == 1.0
    assert len(report.passed_steps) == len(ROADMAP_STEPS)


def test_canonical_layers_do_not_import_legacy_nexus():
    assert scan_legacy_imports(Path.cwd()) == []
    assert_no_legacy_imports(Path.cwd())


def test_readiness_does_not_claim_production_without_runtime_metrics():
    report = evaluate_readiness(project_root=Path.cwd(), metrics={})
    assert report.roadmap_coverage == 1.0
    assert report.production_proven is False
    assert report.runtime_score < 1.0


def test_readiness_can_mark_live_metrics_production_proven():
    report = evaluate_readiness(
        project_root=Path.cwd(),
        metrics={
            "quality_gate_status": "PASS",
            "execution_attempt_count": 10,
            "requests_executed": 10,
            "replay_stability": 0.95,
            "execution_success": 0.95,
            "refuted_accuracy": 0.95,
        },
    )
    assert report.roadmap_coverage == 1.0
    assert report.runtime_score >= 0.95
    assert report.production_proven is True
