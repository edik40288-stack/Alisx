import json
from pathlib import Path

from alisx.executor.unified_executor import ExecutionResult, ExecutorStatus, ExecutionMode
from alisx.verification.orchestrator import OrchestrationResult
from alisx.pipeline import unified_pipeline as up


class CountingExecutor:
    calls = 0
    def __init__(self, *args, **kwargs):
        pass
    def execute(self, *args, **kwargs):
        CountingExecutor.calls += 1
        return ExecutionResult(
            candidate_id=f"exec_{CountingExecutor.calls}",
            status=ExecutorStatus.DRY_RUN,
            mode=ExecutionMode.RAW_HTTP,
            executed_check=False,
            reason="test_budget_stub",
        )


class EmptyOrchestrator:
    def __init__(self, *args, **kwargs):
        pass
    def run(self, *_args, **_kwargs):
        return OrchestrationResult(metrics={"stub_orchestrator": True})


def test_unified_step3_baseline_pass_is_budgeted(tmp_path, monkeypatch):
    input_dir = tmp_path / "input"
    reports_dir = tmp_path / "reports"
    evidence_dir = tmp_path / "evidence"
    input_dir.mkdir()
    requests = [
        {
            "id": f"r{i}",
            "url": f"http://127.0.0.1:7777/api/private/{i}",
            "method": "GET",
            "headers": {"Cookie": "lab=attacker"},
            "role": "attacker",
            "status": 200,
            "response_body": "{\"secret\":\"victim private secret\"}",
        }
        for i in range(8)
    ]
    (input_dir / "requests.json").write_text(json.dumps(requests), encoding="utf-8")

    CountingExecutor.calls = 0
    monkeypatch.setenv("ALISX_LAB_MAX_POWER", "true")
    monkeypatch.setenv("ALISX_ENABLE_LIVE_EXECUTION", "true")
    monkeypatch.setenv("ALISX_ALLOW_HTTP_LIVE", "true")
    monkeypatch.setenv("ALISX_UNIFIED_BASELINE_MAX_CANDIDATES", "3")
    monkeypatch.setenv("ALISX_UNIFIED_BASELINE_MAX_RUNTIME_SECONDS", "999")
    monkeypatch.setenv("ALISX_UNIFIED_REPLAY_TIMEOUT_SEC", "0.25")
    monkeypatch.setattr(up, "UnifiedExecutor", CountingExecutor)
    monkeypatch.setattr(up, "VerificationOrchestrator", EmptyOrchestrator)

    result = up.run_unified_pipeline(
        mode="SAFE_ATTACK",
        input_dir=input_dir,
        reports_dir=reports_dir,
        evidence_dir=evidence_dir,
        target_url="http://127.0.0.1:7777",
    )

    assert CountingExecutor.calls == 3
    assert result.metrics["unified_baseline_executed"] == 3
    assert result.metrics["unified_baseline_skipped_by_budget"] == 5
    assert result.metrics["unified_baseline_timeout_s"] == 0.25
