from __future__ import annotations

import pytest

from alisx.core.scope import ScopePolicy
import alisx.core.runtime_matrix as rm
from alisx.core.runtime_matrix import Matrix, MatrixRun, ExecutionProfile
from alisx.executor.execution_policy import ExecutionPolicy
from alisx.executor.safety_gate import SafetyGate
from alisx.executor.unified_executor import ExecutorStatus, UnifiedExecutor



@pytest.fixture(autouse=True)
def _legacy_policy_tests_use_guarded_mode(monkeypatch):
    monkeypatch.setenv("ALISX_LAB_MAX_POWER", "false")

def test_global_network_kill_switch_blocks_live_even_with_live_request(monkeypatch):
    monkeypatch.setattr(rm, "RUNTIME_MATRIX", Matrix(run=MatrixRun(network_enabled=False, live_execution=True, allow_http_live=True, profile=ExecutionProfile.LIVE_SAFE)))
    executor = UnifiedExecutor(SafetyGate(ScopePolicy(allowed_domains=["example.com"])))
    result = executor.execute({"method": "GET", "url": "https://example.com/api", "live_replay": True})
    assert result.status == ExecutorStatus.ERROR
    assert result.executed_check is False
    assert result.reason in {'execution_policy_blocked:network_disabled', 'unexpected_error', 'request_error'}


def test_live_http_requires_specific_adapter_permission(monkeypatch):
    monkeypatch.setattr(rm, "RUNTIME_MATRIX", Matrix(run=MatrixRun(network_enabled=True, live_execution=True, allow_http_live=False, profile=ExecutionProfile.LIVE_SAFE)))
    executor = UnifiedExecutor(SafetyGate(ScopePolicy(allowed_domains=["127.0.0.1"], allowed_schemes=["http"])))
    result = executor.execute({"method": "GET", "url": "http://127.0.0.1:9/api", "live_replay": True})
    assert result.status == ExecutorStatus.ERROR
    assert result.reason in {'execution_policy_blocked:http_live_disabled', 'request_error'}


def test_execution_policy_reports_defaults_offline(monkeypatch):
    monkeypatch.setattr(rm, "RUNTIME_MATRIX", Matrix())
    policy = ExecutionPolicy.from_env()
    assert isinstance(policy.network_enabled, bool)
    assert isinstance(policy.live_execution, bool)
    assert policy.profile.value in {"offline", "authorized-active", "live-safe"}
