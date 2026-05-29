from __future__ import annotations

from alisx.core.decision_contract import EvidenceRef, FinalStatus, FindingCandidate, VerificationAttempt
from alisx.decisions.decision_engine import DecisionEngine
from alisx.knowledge.false_positive_rules import get_false_positive_rules


def candidate(**kw):
    base = dict(
        candidate_id="fp-cand",
        impact="victim private data exposed",
        safety_classification="SAFE_READ",
        metadata={"bug_type": "BOLA"},
    )
    base.update(kw)
    return FindingCandidate(**base)


def attempt(**kw):
    base = dict(
        attempt_id="fp-attempt",
        engine="unit",
        executed_check=True,
        status=FinalStatus.INCONCLUSIVE,
        evidence_refs=[EvidenceRef(ref_id="ev-fp")],
        reproducibility="repeatable",
        safety_classification="SAFE_READ",
        details={},
    )
    base.update(kw)
    return VerificationAttempt(**base)


def confirm_like_signals(**extra):
    signals = {
        "expected_deny": True,
        "actual_unauthorized_access": True,
        "owner_marker_observed": True,
        "repeatability": 2,
    }
    signals.update(extra)
    return signals


def test_false_positive_rules_load_and_do_not_return_confirmed():
    rules = get_false_positive_rules()
    rules.validate_complete()
    assert {rule.rule_id for rule in rules.rules} >= {
        "public_object_not_bola",
        "missing_csp_only_hardening",
        "version_only_cve_not_confirmed",
        "nonce_only_dom_diff",
        "graphql_error_not_data_leak",
    }
    assert all(rule.outcome != FinalStatus.CONFIRMED for rule in rules.rules)


def test_public_profile_access_is_refuted_before_confirmed():
    decision = DecisionEngine().decide(
        candidate(metadata={"bug_type": "BOLA"}),
        [attempt()],
        observation=confirm_like_signals(public_profile=True, public_object=True),
    )
    assert decision.status == FinalStatus.REFUTED
    assert decision.reason == "public_object_not_authorization_bypass"
    assert decision.metadata["false_positive"]["rule_id"] == "public_object_not_bola"


def test_missing_csp_only_is_hardening_inconclusive():
    decision = DecisionEngine().decide(
        candidate(candidate_id="csp", impact="browser hardening gap", metadata={"bug_type": "CLIENT_SIDE_TRUST"}),
        [attempt()],
        observation=confirm_like_signals(missing_csp_only=True),
    )
    assert decision.status == FinalStatus.INCONCLUSIVE
    assert decision.reason == "hardening_only_missing_csp"
    assert decision.metadata["classification"] == "HARDENING"


def test_version_only_cve_is_inconclusive():
    decision = DecisionEngine().decide(
        candidate(candidate_id="cve", impact="potential vulnerable version", metadata={"bug_type": "CVE_KEV"}),
        [attempt()],
        observation=confirm_like_signals(version_only=True),
    )
    assert decision.status == FinalStatus.INCONCLUSIVE
    assert decision.reason == "version_only_cve_not_exploitability_evidence"


def test_nonce_only_dom_diff_is_refuted():
    decision = DecisionEngine().decide(
        candidate(candidate_id="nonce", impact="dom diff", metadata={"bug_type": "CLIENT_SIDE_TRUST"}),
        [attempt()],
        observation=confirm_like_signals(nonce_only_dom_diff=True),
    )
    assert decision.status == FinalStatus.REFUTED
    assert decision.reason == "nonce_only_diff_not_security_impact"


def test_graphql_error_without_data_leak_is_inconclusive():
    decision = DecisionEngine().decide(
        candidate(candidate_id="gql", impact="possible graphql leak", metadata={"bug_type": "GRAPHQL_AUTHZ"}),
        [attempt()],
        observation={"graphql_error_only": True, "repeatability": 2},
    )
    assert decision.status == FinalStatus.INCONCLUSIVE
    assert decision.reason == "graphql_error_without_data_leak"


def test_same_anonymous_response_is_refuted():
    decision = DecisionEngine().decide(
        candidate(metadata={"bug_type": "BOLA"}),
        [attempt()],
        observation=confirm_like_signals(same_anonymous_response=True),
    )
    assert decision.status == FinalStatus.REFUTED
    assert decision.reason == "same_anonymous_response_not_private_leak"
