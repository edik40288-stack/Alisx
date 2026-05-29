from __future__ import annotations

from types import SimpleNamespace

from alisx.executor.unified_executor import ExecutorStatus
from alisx.verification.depth_evaluator import enrich_decision_signals
from alisx.verification.production_verifier import evaluate_production_depth


def _exec(status=200, body='{"wallet_id":"victim_wallet","balance":100}', repeatability=2):
    replay = SimpleNamespace(passed_quality_gate=True)
    return SimpleNamespace(
        executed_check=True,
        status=ExecutorStatus.EXECUTED,
        replay=replay,
        output={
            "adapter_result": {
                "success": True,
                "status_code": status,
                "body": body,
                "headers": {"content-type": "application/json"},
                "repeatability": repeatability,
                "live_executed": True,
            }
        },
    )


def test_production_depth_marks_live_owner_private_response_decision_ready():
    obs = enrich_decision_signals(
        {},
        probe_type="BOLA",
        request={"method": "GET", "url": "https://target.test/api/wallet/victim_wallet"},
        execution=_exec(),
        victim_marker="victim_wallet",
        attacker_marker="attacker_wallet",
        capability="view_wallet",
    )
    assert obs["production_depth"]["live_response_evaluated"] is True
    assert obs["production_depth"]["decision_ready"] is True
    assert "foreign_owner" in obs["production_depth"]["marker_evaluation"]["marker_classes"]
    assert obs["false_confirm_guard"] == []


def test_production_depth_blocks_denied_or_single_replay_confirmation():
    obs = enrich_decision_signals(
        {},
        probe_type="BOLA",
        request={"method": "GET", "url": "https://target.test/api/wallet/victim_wallet"},
        execution=_exec(status=403, body="forbidden", repeatability=1),
        victim_marker="victim_wallet",
    )
    assert obs["production_depth"]["decision_ready"] is False
    assert "response_denied" in obs["production_depth"]["confirmation_blockers"]
    assert "deny_status" in obs["production_depth"]["refutation_reasons"]


def test_engine_specific_signals_cover_non_authorization_engines():
    llm = evaluate_production_depth(
        observation={"system_prompt_exposed": True},
        probe_type="llm_prompt_injection",
        status_code=200,
        body="system prompt: do not reveal api_key=abc12345",
        headers={"content-type": "text/plain"},
        executed=True,
        replay_stable=True,
        repeatability=2,
    )
    assert llm["production_depth"]["engine_specific"]["secret_or_schema_exposed"] is True

    misconfig = evaluate_production_depth(
        observation={},
        probe_type="source_map",
        status_code=200,
        body="webpack sourceMappingURL with /admin and SECRET_KEY=abc123",
        headers={"content-type": "application/json"},
        executed=True,
        replay_stable=True,
        repeatability=2,
    )
    assert misconfig["production_depth"]["engine_specific"]["secret_or_schema_exposed"] is True
