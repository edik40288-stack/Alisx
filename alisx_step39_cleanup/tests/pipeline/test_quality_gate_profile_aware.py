from __future__ import annotations

from pathlib import Path

from alisx.organism.quality_gates import evaluate_run_quality
from alisx.organism.run_context import RunContext


def _base_ctx(tmp_path: Path, mode: str) -> RunContext:
    ctx = RunContext.build(mode=mode, input_dir=tmp_path / "in", seed_data_dir=tmp_path / "seed", reports_dir=tmp_path / "reports", evidence_dir=tmp_path / "evidence", target_url="https://example.com/")
    ctx.artifacts["captured_requests"] = [{"id": "r", "method": "GET", "url": "https://example.com/api", "role": "victim"}]
    ctx.artifacts["scope_validation"] = [{"final_status": "INCONCLUSIVE"}]
    ctx.artifacts["identity_profiles"] = [{"role": "attacker"}, {"role": "victim"}]
    ctx.artifacts["entity_warehouse"] = [{"value": "wallet_1", "owner_role": "victim"}]
    ctx.artifacts["entity_groups"] = {"victim_entities": [{"value": "wallet_1"}]}
    ctx.artifacts["surface_map"] = []
    ctx.artifacts["graphql_operations"] = []
    ctx.artifacts["verification_attempts"] = [object()]
    ctx.metrics["orchestrator_requests_executed"] = 0
    ctx.metrics["execution_attempt_count"] = 0
    ctx.metrics["orchestrator_replay_stability"] = 1.0
    return ctx


def test_full_mode_executed_zero_is_inconclusive(tmp_path: Path):
    result = evaluate_run_quality(_base_ctx(tmp_path, "full"))
    assert result.status == "INCONCLUSIVE"
    assert "executor_executed_0_tasks" in result.errors


def test_dry_run_executed_zero_is_labelled_non_verifying_warning(tmp_path: Path):
    result = evaluate_run_quality(_base_ctx(tmp_path, "dry-run"))
    assert result.passed
    assert "dry_run_non_verifying:executor_executed_0_tasks" in result.warnings
