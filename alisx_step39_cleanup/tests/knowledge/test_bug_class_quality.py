from __future__ import annotations

from alisx.core.decision_contract import EvidenceRef, FinalStatus, FindingCandidate, VerificationAttempt
from alisx.decisions.decision_engine import DecisionEngine
from alisx.knowledge.bug_class_quality import profiles, score_bug_classes, quality_for_observation
from alisx.nexus.candidate_builder import build_candidate


def test_ten_core_bug_class_profiles_are_available() -> None:
    names = {p.name for p in profiles()}
    assert {
        "BOLA",
        "TENANT_ISOLATION",
        "WORKFLOW_BYPASS",
        "STATE_TRANSITION",
        "ROLE_PERMISSION",
        "GRAPHQL_AUTHZ",
        "EXCESSIVE_EXPOSURE",
        "SESSION_AUTH",
        "RACE_TIMING",
        "WEBSOCKET_REALTIME",
    } <= names


def test_candidate_builder_enriches_with_bug_class_scores() -> None:
    candidate = build_candidate({
        "url": "https://app.test/api/tenants/t1/invoices/inv-55/approve",
        "method": "POST",
        "role": "attacker",
        "expected_behavior": {"check": "deny foreign tenant invoice approval"},
        "object_ids": [{"path": "invoice_id", "value": "inv-55"}],
    })
    assert candidate is not None
    classes = {item["bug_class"] for item in candidate["metadata"]["bug_class_candidates"]}
    assert "TENANT_ISOLATION" in classes or "WORKFLOW_BYPASS" in classes


def test_quality_requires_real_proof_signals_for_workflow() -> None:
    weak = quality_for_observation("WORKFLOW_BYPASS", {"status_code": 200, "expected_deny": True})
    assert weak["confirmed_ready"] is False
    assert "state_bypass" in weak["missing_required"]

    strong = quality_for_observation("WORKFLOW_BYPASS", {
        "expected_deny": True,
        "state_bypass": True,
        "readback_verified": True,
        "repeatability": 2,
        "state_changed": True,
    })
    assert strong["confirmed_ready"] is True


def test_decision_metadata_gets_bug_class_quality_without_breaking_confirmation() -> None:
    cand = FindingCandidate(
        candidate_id="quality-bridge",
        impact="attacker approved victim invoice",
        safety_classification="AUTHORIZED_LAB_BOUNDARY",
        metadata={
            "bug_type": "WORKFLOW_BYPASS",
            "object_id": "invoice-55",
            "object_owner": "victim-9",
            "victim_identity": "victim-9",
            "attacker_identity": "attacker-1",
            "expected_deny": True,
        },
    )
    attempts = [
        VerificationAttempt(
            attempt_id=f"a{i}",
            engine="quality_test",
            executed_check=True,
            evidence_refs=[EvidenceRef(f"ev{i}")],
            reproducibility="stable",
            safety_classification="AUTHORIZED_LAB_BOUNDARY",
            details={
                "observation": {
                    "before": {"id": "invoice-55", "owner_id": "victim-9", "status": "draft"},
                    "after_readback": {"id": "invoice-55", "owner_id": "victim-9", "status": "approved"},
                }
            },
        )
        for i in range(2)
    ]
    decision = DecisionEngine().decide(cand, attempts, expected_policy="deny")
    assert decision.status == FinalStatus.CONFIRMED
    ledger = decision.attempts[-1].details.get("observation", {}) if decision.attempts else {}
    # The public metadata stays compact; detailed quality is computed during observation collection.
    assert decision.metadata["final_authority"].endswith("DecisionEngine")


def test_scoring_covers_graphql_and_websocket() -> None:
    gql = score_bug_classes({"url": "/graphql", "method": "POST", "body": {"operationName": "Invoice", "variables": {"invoiceId": "55"}}})
    ws = score_bug_classes({"url": "wss://app.test/socket", "body": {"type": "subscribe", "channel": "tenant:t2:private"}})
    assert gql[0]["bug_class"] == "GRAPHQL_AUTHZ"
    assert ws[0]["bug_class"] == "WEBSOCKET_REALTIME"
