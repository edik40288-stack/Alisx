from __future__ import annotations

from alisx.core.decision_contract import EvidenceRef, FinalStatus, FindingCandidate, VerificationAttempt
from alisx.decisions.decision_engine import DecisionEngine
from alisx.executor.unified_executor import ExecutionMode, ExecutionResult, ExecutorStatus
from alisx.verification.depth_evaluator import enrich_decision_signals


def test_depth_evaluator_extracts_markers_refutation_and_false_confirm_guards():
    execution = ExecutionResult(
        candidate_id="c1",
        status=ExecutorStatus.EXECUTED,
        mode=ExecutionMode.RAW_HTTP,
        executed_check=True,
        output={"adapter_result": {"status_code": 200, "body": '{"wallet":"wallet_victim","balance":100}', "repeatability": 2}},
    )
    obs = enrich_decision_signals(
        {},
        probe_type="BOLA",
        request={"url": "https://target.test/api/wallet/wallet_victim"},
        execution=execution,
        victim_marker="wallet_victim",
        attacker_marker="wallet_attacker",
        capability="view_wallet",
    )
    assert obs["actual_unauthorized_access"] is True
    assert obs["owner_marker_observed"] is True
    assert obs["private_marker_observed"] is True
    assert obs["capability_marker_observed"] is True
    assert obs["false_confirm_guard"] == []
    assert "owner" in obs["verification_depth"]["marker_classes"]


def test_depth_evaluator_keeps_public_same_response_out_of_confirmed_path():
    execution = ExecutionResult(
        candidate_id="c2",
        status=ExecutorStatus.EXECUTED,
        mode=ExecutionMode.RAW_HTTP,
        executed_check=True,
        output={"adapter_result": {"status_code": 200, "body": "public news page", "repeatability": 2}},
    )
    obs = enrich_decision_signals(
        {"same_public_response": True, "actual_unauthorized_access": True},
        probe_type="ROLE_DIFF",
        request={"url": "https://target.test/news"},
        execution=execution,
    )
    assert "same_public_response" in obs["false_confirm_guard"]
    decision = DecisionEngine().decide(
        FindingCandidate(candidate_id="c2", impact="test", safety_classification="SAFE_READ"),
        [VerificationAttempt(
            attempt_id="a2",
            engine="depth-test",
            executed_check=True,
            evidence_refs=[EvidenceRef(ref_id="ev2")],
            reproducibility="repeatable",
            safety_classification="SAFE_READ",
            details={"observation": obs},
        )],
        observation=obs,
    )
    assert decision.status is FinalStatus.REFUTED


def test_depth_evaluator_redacts_secret_values_from_observation_body():
    execution = ExecutionResult(
        candidate_id="c3",
        status=ExecutorStatus.EXECUTED,
        mode=ExecutionMode.RAW_HTTP,
        executed_check=True,
        output={"adapter_result": {"status_code": 200, "body": "token=supersecretvalue Authorization: Bearer abcdefghijkl", "repeatability": 2}},
    )
    obs = enrich_decision_signals({}, probe_type="LLM", request={}, execution=execution)
    rendered = str(obs).lower()
    assert "supersecretvalue" not in rendered
    assert "abcdefghijkl" not in rendered
    assert "<redacted_token>" in rendered
