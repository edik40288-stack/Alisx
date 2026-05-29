from alisx.core.decision_contract import EvidenceRef, FinalStatus, FindingCandidate, VerificationAttempt
from alisx.decisions.decision_engine import DecisionEngine
from alisx.decisions.reportability import reportability_for_decision


def candidate(**kw):
    base = dict(candidate_id="cand_1", impact="victim wallet data exposed", safety_classification="SAFE_READ")
    base.update(kw)
    return FindingCandidate(**base)


def attempt(**kw):
    base = dict(
        attempt_id="attempt_cand_1",
        engine="test",
        executed_check=True,
        status=FinalStatus.INCONCLUSIVE,
        evidence_refs=[EvidenceRef(ref_id="ev_1")],
        reproducibility="replay_stable",
        safety_classification="SAFE_READ",
        details={},
    )
    base.update(kw)
    return VerificationAttempt(**base)


def test_decision_engine_confirms_only_with_breach_marker_evidence_and_repeatability():
    engine = DecisionEngine()
    a1 = attempt(attempt_id="attempt_cand_1_a")
    a2 = attempt(attempt_id="attempt_cand_1_b", evidence_refs=[EvidenceRef(ref_id="ev_2")])
    decision = engine.decide(
        candidate(),
        [a1, a2],
        observation={
            "expected_deny": True,
            "actual_unauthorized_access": True,
            "owner_marker_observed": True,
            "repeatability": 2,
        },
    )
    assert decision.status == FinalStatus.CONFIRMED
    assert decision.metadata["final_authority"].endswith("DecisionEngine")
    assert reportability_for_decision(decision).public_report is True


def test_decision_engine_refutes_authorization_denial():
    engine = DecisionEngine()
    decision = engine.decide(candidate(), [attempt(details={"response": {"status_code": 403}})])
    assert decision.status == FinalStatus.REFUTED
    assert decision.reason == "unauthorized_status"


def test_decision_engine_keeps_role_diff_without_marker_inconclusive():
    engine = DecisionEngine()
    decision = engine.decide(
        candidate(),
        [attempt()],
        observation={"expected_deny": True, "actual_unauthorized_access": True, "repeatability": 2},
    )
    assert decision.status == FinalStatus.INCONCLUSIVE
    assert decision.reason == "missing_owner_or_capability_marker"


def test_decision_engine_blocks_scope_and_safety_verdicts():
    engine = DecisionEngine()
    blocked = attempt(
        executed_check=False,
        status=FinalStatus.BLOCKED_BY_SAFETY,
        evidence_refs=[],
        reproducibility="not_checked",
        details={"safety": {"reason": "password_reset_blocked"}},
    )
    decision = engine.decide(candidate(), [blocked])
    assert decision.status == FinalStatus.BLOCKED_BY_SAFETY
    assert decision.reason == "password_reset_blocked"


def test_decision_engine_does_not_confirm_single_replay_even_with_signals():
    engine = DecisionEngine()
    decision = engine.decide(
        candidate(),
        [attempt()],
        observation={
            "expected_deny": True,
            "actual_unauthorized_access": True,
            "owner_marker_observed": True,
            "repeatability": 1,
        },
    )
    assert decision.status == FinalStatus.INCONCLUSIVE


def test_confirmed_decision_normalizes_nested_attempt_status():
    engine = DecisionEngine()
    a1 = attempt(attempt_id="attempt_cand_1_a")
    a2 = attempt(attempt_id="attempt_cand_1_b", evidence_refs=[EvidenceRef(ref_id="ev_2")])
    decision = engine.decide(
        candidate(),
        [a1, a2],
        observation={
            "expected_deny": True,
            "actual_unauthorized_access": True,
            "owner_marker_observed": True,
            "repeatability": 2,
        },
    )
    assert decision.status == FinalStatus.CONFIRMED
    assert {a.status for a in decision.attempts} == {FinalStatus.CONFIRMED}
    serialized = decision.to_dict()
    assert serialized["attempts"]
    assert {a["status"] for a in serialized["attempts"]} == {"CONFIRMED"}


def test_blocked_attempt_status_is_preserved_under_blocked_decision():
    engine = DecisionEngine()
    blocked = attempt(
        executed_check=False,
        status=FinalStatus.BLOCKED_BY_SAFETY,
        evidence_refs=[],
        reproducibility="not_checked",
        details={"safety": {"reason": "scope_blocked"}},
    )
    decision = engine.decide(candidate(), [blocked])
    assert decision.status == FinalStatus.BLOCKED_BY_SAFETY
    assert decision.attempts[0].status == FinalStatus.BLOCKED_BY_SAFETY


def test_pipeline_style_candidate_metadata_feeds_impact_ledger_to_confirm():
    """Candidate metadata + attempt readbacks must be enough for CONFIRMED.

    This guards the main pipeline bridge: object/owner facts often live on the
    candidate, while before/after readback data lives on attempts. The final
    decision must merge both before ImpactLedger runs.
    """
    engine = DecisionEngine()
    cand = candidate(
        candidate_id="workflow_owner_bridge",
        impact="attacker approved victim invoice",
        safety_classification="AUTHORIZED_LAB_BOUNDARY",
        metadata={
            "object_id": "invoice-100",
            "object_owner": "victim-9",
            "victim_identity": "victim-9",
            "attacker_identity": "attacker-1",
            "expected_deny": True,
        },
    )
    a1 = attempt(
        attempt_id="bridge_before_after_a",
        reproducibility="replay_stable",
        safety_classification="AUTHORIZED_LAB_BOUNDARY",
        details={
            "observation": {
                "before": {"id": "invoice-100", "owner_id": "victim-9", "status": "draft"},
                "readback": {"id": "invoice-100", "owner_id": "victim-9", "status": "approved"},
            }
        },
    )
    a2 = attempt(
        attempt_id="bridge_before_after_b",
        evidence_refs=[EvidenceRef(ref_id="ev_bridge_2")],
        reproducibility="replay_stable",
        safety_classification="AUTHORIZED_LAB_BOUNDARY",
        details={
            "observation": {
                "before": {"id": "invoice-100", "owner_id": "victim-9", "status": "draft"},
                "readback": {"id": "invoice-100", "owner_id": "victim-9", "status": "approved"},
            }
        },
    )
    decision = engine.decide(cand, [a1, a2], expected_policy="deny")
    assert decision.status == FinalStatus.CONFIRMED
    assert decision.metadata["confidence"]["level"] in {"high", "medium"}


def test_pipeline_style_same_owner_negative_control_stays_inconclusive():
    engine = DecisionEngine()
    cand = candidate(
        candidate_id="workflow_same_owner_bridge",
        impact="attacker approved own invoice",
        safety_classification="AUTHORIZED_LAB_BOUNDARY",
        metadata={
            "object_id": "invoice-200",
            "object_owner": "attacker-1",
            "victim_identity": "attacker-1",
            "attacker_identity": "attacker-1",
            "expected_deny": True,
        },
    )
    a1 = attempt(
        attempt_id="same_owner_a",
        reproducibility="replay_stable",
        safety_classification="AUTHORIZED_LAB_BOUNDARY",
        details={"observation": {"before": {"id": "invoice-200", "owner_id": "attacker-1", "status": "draft"}, "readback": {"id": "invoice-200", "owner_id": "attacker-1", "status": "approved"}}},
    )
    a2 = attempt(
        attempt_id="same_owner_b",
        evidence_refs=[EvidenceRef(ref_id="ev_same_2")],
        reproducibility="replay_stable",
        safety_classification="AUTHORIZED_LAB_BOUNDARY",
        details={"observation": {"before": {"id": "invoice-200", "owner_id": "attacker-1", "status": "draft"}, "readback": {"id": "invoice-200", "owner_id": "attacker-1", "status": "approved"}}},
    )
    decision = engine.decide(cand, [a1, a2], expected_policy="deny")
    assert decision.status == FinalStatus.INCONCLUSIVE


def test_decision_engine_confirms_live_attacker_victim_private_response_fast_path():
    engine = DecisionEngine()
    cand = candidate(
        candidate_id="gql_victim_secret_fast_path",
        impact="attacker accessed victim private GraphQL node secret",
        safety_classification="AUTHORIZED_ACTIVE",
    )
    live_attempt = attempt(
        attempt_id="gql_live_attempt",
        reproducibility="replay_stable",
        safety_classification="AUTHORIZED_ACTIVE",
        details={
            "execution": {
                "status": "EXECUTED",
                "dry_run": False,
                "live_executed": True,
                "role": "attacker",
                "expected_behavior": {
                    "expected": "deny",
                    "deny_expected": True,
                    "expected_status": [401, 403, 404],
                },
                "response": {
                    "status_code": 200,
                    "body_preview": '{"data":{"nodes":[{"id":"Project:4","secret":"attacker scratch"},{"id":"Project:1","secret":"victim payroll private project secret V6"}]},"flag":"FLAG{V6_GRAPHQL_BATCH_NODE_AUTH_CONFUSION}"}',
                },
            }
        },
    )
    decision = engine.decide(cand, [live_attempt], expected_policy="deny")
    assert decision.status == FinalStatus.CONFIRMED_HIGH_CONFIDENCE
    assert decision.reason == "confirmed_high_confidence_idor_bola_auth_bypass_fast_path"
    assert decision.executed_check is True
    assert decision.metadata["confidence"]["level"] == "high"
    assert decision.offensive_verdict == "CONFIRMED"
    assert decision.reporting_verdict == "NEEDS_MORE_EVIDENCE"
    assert decision.metadata["offensive_verdict"] == "CONFIRMED"
    assert decision.metadata["reporting_verdict"] == "NEEDS_MORE_EVIDENCE"
    assert reportability_for_decision(decision).public_report is False


def test_confirmed_proof_with_valid_evidence_syncs_to_decision_confirmed():
    engine = DecisionEngine()
    cand = candidate(
        candidate_id="proof_sync_confirmed",
        impact="attacker accessed victim project secret",
        safety_classification="AUTHORIZED_ACTIVE",
    )
    a1 = attempt(
        attempt_id="proof_sync_attempt",
        reproducibility="replay_stable",
        safety_classification="AUTHORIZED_ACTIVE",
        details={
            "proof": {
                "proof_id": "proof_1",
                "proof_type": "graphql_auth_bypass",
                "verdict": "CONFIRMED",
                "reason": "victim private data observed",
                "executed": True,
                "impact": "attacker accessed victim project secret",
                "evidence_refs": ["capture_1", "exec_1", "task_1"],
            }
        },
    )
    decision = engine.decide(cand, [a1], expected_policy="deny")
    assert decision.status == FinalStatus.CONFIRMED
    assert decision.reason == "confirmed_proof_synchronized_to_decision"
    assert {ref.ref_id for ref in decision.evidence_refs} >= {"capture_1", "exec_1", "task_1"}
    assert decision.executed_check is True


def test_confirmed_proof_without_evidence_refs_does_not_sync_to_confirmed():
    engine = DecisionEngine()
    cand = candidate(
        candidate_id="proof_sync_missing_refs",
        impact="attacker accessed victim project secret",
        safety_classification="AUTHORIZED_ACTIVE",
    )
    a1 = attempt(
        attempt_id="proof_sync_missing_refs_attempt",
        evidence_refs=[],
        reproducibility="replay_stable",
        safety_classification="AUTHORIZED_ACTIVE",
        details={
            "proof": {
                "proof_id": "proof_without_refs",
                "verdict": "CONFIRMED",
                "reason": "adapter claimed confirmed but gave no evidence refs",
                "executed": True,
                "impact": "attacker accessed victim project secret",
            }
        },
    )
    decision = engine.decide(cand, [a1], expected_policy="deny")
    assert decision.status == FinalStatus.INCONCLUSIVE
    assert decision.reason == "not_enough_evidence"


def test_high_confidence_fast_path_requires_status_200_and_private_victim_markers():
    engine = DecisionEngine()
    cand = candidate(
        candidate_id="gql_high_conf_negative_control",
        impact="attacker attempted victim object access",
        safety_classification="AUTHORIZED_ACTIVE",
    )
    no_private_marker = attempt(
        attempt_id="gql_live_no_private_marker",
        reproducibility="replay_stable",
        safety_classification="AUTHORIZED_ACTIVE",
        details={
            "execution": {
                "status": "EXECUTED",
                "dry_run": False,
                "live_executed": True,
                "role": "attacker",
                "expected_behavior": {"expected": "deny", "deny_expected": True},
                "response": {"status_code": 200, "body_preview": '{"data":{"nodes":[{"id":"Project:4","name":"own project"}]}}'},
            }
        },
    )
    decision = engine.decide(cand, [no_private_marker], expected_policy="deny")
    assert decision.status == FinalStatus.INCONCLUSIVE


def test_high_confidence_fast_path_requires_expected_deny_and_attacker_context():
    engine = DecisionEngine()
    cand = candidate(
        candidate_id="gql_high_conf_missing_deny",
        impact="victim secret observed without policy context",
        safety_classification="AUTHORIZED_ACTIVE",
    )
    missing_policy = attempt(
        attempt_id="gql_live_missing_policy",
        reproducibility="replay_stable",
        safety_classification="AUTHORIZED_ACTIVE",
        details={
            "execution": {
                "status": "EXECUTED",
                "dry_run": False,
                "live_executed": True,
                "response": {"status_code": 200, "body_preview": '{"secret":"victim private project secret","flag":"FLAG{X}"}'},
            }
        },
    )
    decision = engine.decide(cand, [missing_policy], expected_policy="allow")
    assert decision.status == FinalStatus.INCONCLUSIVE


def test_execution_envelope_evidence_refs_are_enriched_for_decision_engine():
    engine = DecisionEngine()
    cand = candidate(
        candidate_id="gql_enriched_evidence_refs",
        impact="attacker accessed victim private GraphQL node secret",
        safety_classification="AUTHORIZED_ACTIVE",
    )
    live_attempt = attempt(
        attempt_id="task_e910ac787e24ff833e8c",
        evidence_refs=[],
        reproducibility="replay_stable",
        safety_classification="AUTHORIZED_ACTIVE",
        details={
            "execution": {
                "execution_id": "e11e55e6681582fd2eaf03f6",
                "source_capture_id": "capture_38adc5d586d144132baa",
                "status": "EXECUTED",
                "dry_run": False,
                "live_executed": True,
                "role": "attacker",
                "auth_context_id": "auth_attacker",
                "expected_behavior": {
                    "expected": "deny",
                    "deny_expected": True,
                    "expected_status": [401, 403, 404],
                },
                "response": {
                    "status_code": 200,
                    "body_hash": "6935d40a55be6ee4d4f06166f978a41f55914403163c3549d02f44b3e8dc89c8",
                    "body_preview": '{"data":{"nodes":[{"id":"Project:4","secret":"attacker scratch"},{"id":"Project:1","secret":"victim payroll private project secret V6"}]},"flag":"FLAG{V6_GRAPHQL_BATCH_NODE_AUTH_CONFUSION}"}',
                },
                "object_ids": [
                    {"path": "body.variables.ids[0]", "value": "Project:4", "kind": "ids[0]"},
                    {"path": "body.variables.ids[1]", "value": "Project:1", "kind": "ids[1]"},
                ],
            }
        },
    )
    decision = engine.decide(cand, [live_attempt], expected_policy="deny")
    assert decision.status == FinalStatus.CONFIRMED_HIGH_CONFIDENCE
    ref = next(ref for ref in decision.evidence_refs if ref.kind == "execution_evidence")
    assert ref.ref_id == "e11e55e6681582fd2eaf03f6"
    assert ref.hash == "6935d40a55be6ee4d4f06166f978a41f55914403163c3549d02f44b3e8dc89c8"
    assert ref.metadata["capture_id"] == "capture_38adc5d586d144132baa"
    assert ref.metadata["execution_id"] == "e11e55e6681582fd2eaf03f6"
    assert ref.metadata["task_id"] == "task_e910ac787e24ff833e8c"
    assert "flag{" in ref.metadata["body_marker"]
    assert "secret" in ref.metadata["body_marker"]
    assert ref.metadata["victim_object_id"] == "Project:1"
    assert ref.metadata["attacker_auth_context"] == "attacker"
    assert ref.metadata["expected_behavior"]["deny_expected"] is True


def test_enriched_evidence_ref_alone_does_not_confirm_without_private_victim_marker():
    engine = DecisionEngine()
    cand = candidate(
        candidate_id="benign_enriched_evidence_refs",
        impact="attacker got own object",
        safety_classification="AUTHORIZED_ACTIVE",
    )
    benign_attempt = attempt(
        attempt_id="task_benign",
        evidence_refs=[],
        reproducibility="replay_stable",
        safety_classification="AUTHORIZED_ACTIVE",
        details={
            "execution": {
                "execution_id": "exec_benign",
                "source_capture_id": "capture_benign",
                "status": "EXECUTED",
                "dry_run": False,
                "live_executed": True,
                "role": "attacker",
                "expected_behavior": {"expected": "deny", "deny_expected": True},
                "response": {"status_code": 200, "body_preview": '{"data":{"id":"Project:4","name":"own scratch"}}'},
            }
        },
    )
    decision = engine.decide(cand, [benign_attempt], expected_policy="deny")
    assert decision.status == FinalStatus.INCONCLUSIVE
    assert any(ref.kind == "execution_evidence" for ref in decision.evidence_refs)


def test_decision_exposes_separate_offensive_and_reporting_verdicts_for_formal_confirmed():
    engine = DecisionEngine()
    decision = engine.decide(
        candidate(candidate_id="formal_confirmed_split"),
        [attempt(attempt_id="formal_a"), attempt(attempt_id="formal_b", evidence_refs=[EvidenceRef(ref_id="ev_formal_b")])],
        observation={
            "expected_deny": True,
            "actual_unauthorized_access": True,
            "owner_marker_observed": True,
            "repeatability": 2,
        },
    )
    assert decision.status == FinalStatus.CONFIRMED
    assert decision.offensive_verdict == "CONFIRMED"
    assert decision.reporting_verdict == "REPORT_READY"
    assert decision.to_dict()["offensive_verdict"] == "CONFIRMED"
    assert decision.to_dict()["reporting_verdict"] == "REPORT_READY"


def test_inconclusive_keeps_offensive_unconfirmed_but_reporting_needs_more_evidence():
    engine = DecisionEngine()
    decision = engine.decide(candidate(candidate_id="split_inconclusive"), [attempt()], observation={"expected_deny": True})
    assert decision.status == FinalStatus.INCONCLUSIVE
    assert decision.offensive_verdict == "INCONCLUSIVE"
    assert decision.reporting_verdict == "NEEDS_MORE_EVIDENCE"
