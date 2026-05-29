from __future__ import annotations

from pathlib import Path

from alisx.core.decision_contract import FinalStatus
from alisx.core.evidence_store import EvidenceStore
from alisx.decisions.decision_engine import DecisionEngine
from alisx.engines.frontend_client_trust.engine import (
    FrontendClientTrustEngine,
    FrontendClientTrustProbeType,
)
from alisx.executor.unified_executor import UnifiedExecutor
from alisx.core.scope import ScopePolicy
from alisx.core.safety_gate import SafetyGate


def test_dom_diff_only_is_inconclusive_not_confirmed() -> None:
    engine = FrontendClientTrustEngine()
    result = engine.run(
        semantic_diffs=[{
            "buttons": ["Admin export"],
            "disabled_enabled_states": [{"button": "Admin export", "state": "enabled"}],
            "only_nonce_diff": False,
        }]
    )
    assert result.probes
    assert result.probes[0].probe_type == FrontendClientTrustProbeType.DOM_STATE_SEMANTIC_DIFF
    assert result.attempts[0].executed_check is False
    assert result.decisions[0].status == FinalStatus.INCONCLUSIVE
    assert result.attempts[0].details["observation"]["dom_diff_only"] is True


def test_nonce_or_build_artifacts_do_not_plan_findings() -> None:
    engine = FrontendClientTrustEngine()
    result = engine.run(requests=[{
        "url": "https://app.example/_next/static/chunk.js",
        "method": "GET",
        "response_body": "buildId abcdef0123456789 nonce 9b1c2d3e4f",
    }])
    assert result.probes == []
    assert result.decisions == []


def test_backing_api_server_acceptance_can_be_decided_by_decision_engine(tmp_path: Path) -> None:
    store = EvidenceStore(root_dir=tmp_path)
    executor = UnifiedExecutor(SafetyGate(ScopePolicy(allowed_domains=["example.com"])))
    engine = FrontendClientTrustEngine(executor=executor, decision_engine=DecisionEngine(), evidence_store=store)
    result = engine.run(requests=[{
        "id": "req-admin-export",
        "url": "https://example.com/api/admin/export-users",
        "method": "GET",
        "role": "attacker",
        "response_body": "victim_private_marker export_users capability_marker",
        "status": 200,
        "server_accepts_client_state": True,
        "forbidden_route_api_works": True,
        "capability_marker": "export_users",
        "private_marker": "victim_private_marker",
        "repeatability": 2,
    }])
    assert result.probes
    assert result.attempts[0].executed_check is True
    assert result.attempts[0].evidence_refs
    assert result.decisions[0].status in {FinalStatus.CONFIRMED, FinalStatus.INCONCLUSIVE, FinalStatus.ERROR}
    assert result.decisions[0].metadata["final_authority"] == "alisx.decisions.decision_engine.DecisionEngine"


def test_pipeline_engine_metrics_expose_no_dom_only_confirmation(tmp_path: Path) -> None:
    engine = FrontendClientTrustEngine()
    result = engine.run(requests=[{
        "url": "https://example.com/app/settings",
        "method": "GET",
        "response_body": "disabled button feature flag localStorage role guard",
    }])
    assert result.metrics["dom_only_can_confirm"] is False
    assert result.metrics["backing_api_required"] is True
