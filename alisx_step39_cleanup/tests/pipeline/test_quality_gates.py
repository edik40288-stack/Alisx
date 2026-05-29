from __future__ import annotations

from pathlib import Path

from alisx.core.decision_contract import DECISION_ENGINE_AUTHORITY, EvidenceRef, FinalStatus, VerificationDecision
from alisx.organism.quality_gates import evaluate_run_quality
from alisx.organism.run_context import RunContext
from alisx.pipeline.unified_pipeline import UnifiedPipeline


def _ctx(tmp_path: Path) -> RunContext:
    ctx = RunContext.build(
        input_dir=tmp_path / "input",
        seed_data_dir=tmp_path / "seed",
        reports_dir=tmp_path / "reports",
        evidence_dir=tmp_path / "evidence",
        target_url="https://example.com/",
    )
    ctx.artifacts["captured_requests"] = [
        {"id": "a", "method": "GET", "url": "https://example.com/api/a", "role": "attacker", "status": 200},
        {"id": "v", "method": "GET", "url": "https://example.com/api/v", "role": "victim", "status": 200},
    ]
    ctx.artifacts["scope_validation"] = [{"final_status": "INCONCLUSIVE"}]
    ctx.artifacts["identity_profiles"] = [{"role": "attacker"}, {"role": "victim"}]
    ctx.artifacts["entity_warehouse"] = [{"value": "wallet_1", "type": "wallet_id", "owner_role": "victim"}]
    ctx.artifacts["entity_groups"] = {"victim_entities": [{"value": "wallet_1"}]}
    ctx.artifacts["surface_map"] = []
    ctx.artifacts["graphql_operations"] = []
    ctx.artifacts["verification_attempts"] = [object()]
    ctx.metrics["orchestrator_requests_executed"] = 1
    ctx.metrics["orchestrator_replay_stability"] = 0.95
    return ctx


def test_quality_gate_blocks_out_of_scope_url(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path)
    ctx.artifacts["scope_validation"] = [{"final_status": "BLOCKED_BY_SCOPE"}]

    result = evaluate_run_quality(ctx)

    assert result.status == "BLOCKED"
    assert result.final_status == FinalStatus.BLOCKED_BY_SCOPE
    assert result.suppress_confirmed_reports is True
    assert "scope_invalid:out_of_scope_target" in result.errors


def test_quality_gate_warns_on_missing_victim_entities(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path)
    ctx.artifacts["entity_warehouse"] = []
    ctx.artifacts["entity_groups"] = {}

    result = evaluate_run_quality(ctx)

    assert result.passed
    assert "no_victim_entities" in result.warnings


def test_quality_gate_blocks_executor_zero_tasks(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path)
    ctx.metrics["orchestrator_requests_executed"] = 0

    result = evaluate_run_quality(ctx)

    assert result.status == "INCONCLUSIVE"
    assert result.suppress_confirmed_reports is True
    assert "executor_executed_0_tasks" in result.errors


def test_quality_gate_blocks_low_replay_stability(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path)
    ctx.metrics["orchestrator_replay_stability"] = 0.29

    result = evaluate_run_quality(ctx)

    assert result.status == "INCONCLUSIVE"
    assert "replay_stability_below_threshold" in result.errors


def test_quality_gate_warns_on_graphql_endpoint_without_payload(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path)
    ctx.artifacts["surface_map"] = [{"url": "https://example.com/graphql", "graphql": True}]
    ctx.artifacts["graphql_operations"] = []

    result = evaluate_run_quality(ctx)

    assert result.passed
    assert "no_graphql_payloads" in result.warnings


def test_pipeline_suppresses_confirmed_reports_when_quality_gate_fails(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path)
    confirmed = VerificationDecision(
        status=FinalStatus.CONFIRMED,
        candidate_id="cand_1",
        reason="would be confirmed without gate",
        evidence_refs=[EvidenceRef(ref_id="ev1", kind="http", path=str(tmp_path / "evidence" / "ev1.json"))],
        impact="private object exposure",
        reproducibility="repeatable",
        safety_classification="SAFE_READ",
        executed_check=True,
        final_authority=DECISION_ENGINE_AUTHORITY,
    )
    ctx.artifacts["decisions"] = [confirmed]
    ctx.artifacts["hypotheses"] = []
    ctx.metrics["orchestrator_replay_stability"] = 0.10

    pipeline = UnifiedPipeline(ctx)
    pipeline.build_reports()

    confirmed_report = (ctx.reports_dir / "confirmed_findings.md").read_text(encoding="utf-8")
    final_decisions = (ctx.reports_dir / "FINAL_DECISIONS.json").read_text(encoding="utf-8")
    assert "would be confirmed without gate" not in confirmed_report
    assert '"CONFIRMED"' not in final_decisions
    assert "quality_gate_suppressed_confirmed_report" in final_decisions
