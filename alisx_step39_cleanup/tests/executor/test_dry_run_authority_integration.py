from __future__ import annotations

from alisx.executor.http_executor import HttpReplayExecutor
from alisx.executor.replay_fidelity import ReplayFidelityLayer
from alisx.executor.safety_gate import SafetyGate
from alisx.core.scope import ScopePolicy


def _policy() -> ScopePolicy:
    return ScopePolicy(allowed_domains=["shop.example", "example"], require_explicit_domain_scope=True)


def test_http_executor_never_overrides_explicit_dry_run_in_lab_max_power(monkeypatch):
    monkeypatch.setenv("ALISX_LAB_MAX_POWER", "1")
    monkeypatch.setenv("ALISX_TARGET_URL", "https://shop.example")

    result = HttpReplayExecutor().raw_http_replay(
        {"method": "GET", "url": "https://shop.example/api/orders", "dry_run": True, "offline": True},
        dry_run=True,
        timeout_s=0.01,
    )

    assert result.success is True
    assert result.live_executed is False
    assert result.reason == "dry_run_http_envelope_replayable"


def test_replay_fidelity_never_performs_live_network_for_explicit_dry_run_in_lab_max_power(monkeypatch):
    monkeypatch.setenv("ALISX_LAB_MAX_POWER", "1")
    monkeypatch.setenv("ALISX_TARGET_URL", "https://shop.example")

    layer = ReplayFidelityLayer(SafetyGate(_policy()))
    report = layer.evaluate(
        {"id": "dry", "method": "GET", "url": "https://shop.example/api/orders", "dry_run": True, "offline": True},
        engine="test.dry_run_authority",
    )

    assert report.total_attempts >= 1
    assert report.attempts[0].success is True
    assert report.attempts[0].reason == "dry_run_http_envelope_replayable"

from alisx.executor.graphql_executor import GraphQLReplayExecutor


def test_graphql_executor_preserves_explicit_dry_run_in_lab_max_power(monkeypatch):
    monkeypatch.setenv("ALISX_LAB_MAX_POWER", "1")
    monkeypatch.setenv("ALISX_TARGET_URL", "https://shop.example")

    result = GraphQLReplayExecutor().graphql_aware_replay(
        {
            "method": "POST",
            "url": "https://shop.example/graphql",
            "headers": {"content-type": "application/json"},
            "json": {"query": "mutation Approve($id:ID!){ approve(id:$id){ id }}", "variables": {"id": "100"}},
            "dry_run": True,
            "offline": True,
        },
        dry_run=True,
    )

    assert result.live_executed is False
    assert result.http_result["reason"] == "dry_run_http_envelope_replayable"

from alisx.executor.unified_executor import UnifiedExecutor


def test_unified_executor_pipeline_dry_run_overrides_unmarked_engine_probe(monkeypatch):
    monkeypatch.setenv("ALISX_LAB_MAX_POWER", "1")
    monkeypatch.setenv("ALISX_TARGET_URL", "https://shop.example")
    monkeypatch.setenv("ALISX_PIPELINE_DRY_RUN", "1")

    result = UnifiedExecutor(SafetyGate(_policy())).execute(
        {"candidate_id": "probe", "request": {"method": "GET", "url": "https://shop.example/api/v2"}},
        engine="test.pipeline_dry_run",
    )

    assert result.executed_check is False
    assert result.output["adapter_result"]["live_executed"] is False
    assert result.output["adapter_result"]["reason"] == "dry_run_http_envelope_replayable"
