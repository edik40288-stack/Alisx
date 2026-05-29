from __future__ import annotations

import json

from alisx.corpus.request_canonicalizer import canonicalize_corpus
from alisx.core.decision_contract import EvidenceRef, FinalStatus, FindingCandidate, VerificationAttempt
from alisx.decisions.decision_engine import DecisionEngine


def test_canonical_corpus_preserves_role_session_top_level():
    payload = {
        "capture_id": "a1",
        "capture_role": "attacker",
        "session_id": "sess-attacker",
        "profile_id": "attacker-browser",
        "request": {"method": "GET", "url": "http://local.test/api/me", "headers": {"Cookie": "sid=a"}},
        "response": {"status": 200, "body": {"id": "attacker-1"}},
    }
    row = canonicalize_corpus([payload]).requests[0].to_dict()
    assert row["role"] == "attacker"
    assert row["capture_role"] == "attacker"
    assert row["session_id"] == "sess-attacker"
    assert row["profile_id"] == "attacker-browser"


def test_business_logic_own_account_discount_and_unverified_checkout_can_confirm():
    candidate = FindingCandidate(
        candidate_id="biz-shop-chain",
        title="Unverified checkout with over-limit coupon",
        source="business_lab",
        target={"url": "http://127.0.0.1/api/checkout/confirm", "method": "POST"},
        hypothesis="Server must enforce verification and coupon limits at checkout.",
        impact="Unverified user can purchase with 100% discount despite a 50% coupon cap.",
        safety_classification="AUTHORIZED_ACTIVE",
        metadata={
            "bug_type": "business_logic_bypass",
            "expected_policy": "deny",
            "expected_deny": True,
            "object_id": "order-a",
            "attacker_identity": "attacker-1",
            "object_owner": "attacker-1",
        },
    )
    before = {"id": "order-a", "owner_id": "attacker-1", "status": "draft", "total": 10000, "discount_pct": 50, "max_discount_pct": 50, "verified_required": True, "verified": False}
    after = {"id": "order-a", "owner_id": "attacker-1", "status": "paid", "total": 0, "discount_pct": 100, "max_discount_pct": 50, "verified_required": True, "verified": False, "checkout_accepted": True}
    attempts = [
        VerificationAttempt(
            attempt_id="biz1",
            engine="business_lab",
            executed_check=True,
            status=FinalStatus.INCONCLUSIVE,
            evidence_refs=[EvidenceRef("biz-before-after-1", kind="readback")],
            reproducibility="repeatable",
            safety_classification="AUTHORIZED_ACTIVE",
            details={"observation": {"before": before, "readback": after, "expected_deny": True, "repeatability": 2}},
        ),
        VerificationAttempt(
            attempt_id="biz2",
            engine="business_lab",
            executed_check=True,
            status=FinalStatus.INCONCLUSIVE,
            evidence_refs=[EvidenceRef("biz-before-after-2", kind="readback")],
            reproducibility="repeatable",
            safety_classification="AUTHORIZED_ACTIVE",
            details={"observation": {"before": before, "readback": after, "expected_deny": True, "repeatability": 2}},
        ),
    ]
    decision = DecisionEngine().decide(candidate, attempts, expected_policy="deny", impact=candidate.impact)
    assert decision.status == FinalStatus.CONFIRMED, json.dumps(decision.to_dict(), indent=2, default=str)
    assert decision.reason == "unauthorized_boundary_or_state_bypass_observed"


def test_normal_own_account_purchase_without_policy_contradiction_not_confirmed():
    candidate = FindingCandidate(
        candidate_id="normal-shop",
        title="Normal verified checkout",
        source="business_lab",
        target={"url": "http://127.0.0.1/api/checkout/confirm", "method": "POST"},
        hypothesis="Control case.",
        impact="",
        safety_classification="AUTHORIZED_ACTIVE",
        metadata={"bug_type": "business_logic_bypass", "expected_policy": "deny", "expected_deny": True, "object_id": "order-ok", "attacker_identity": "attacker-1", "object_owner": "attacker-1"},
    )
    before = {"id": "order-ok", "owner_id": "attacker-1", "status": "draft", "total": 10000, "discount_pct": 50, "max_discount_pct": 50, "verified_required": True, "verified": True}
    after = {"id": "order-ok", "owner_id": "attacker-1", "status": "paid", "total": 5000, "discount_pct": 50, "max_discount_pct": 50, "verified_required": True, "verified": True, "checkout_accepted": True}
    attempts = [VerificationAttempt(attempt_id="ctrl1", engine="business_lab", executed_check=True, status=FinalStatus.INCONCLUSIVE, evidence_refs=[EvidenceRef("ctrl", kind="readback")], reproducibility="repeatable", safety_classification="AUTHORIZED_ACTIVE", details={"observation": {"before": before, "readback": after, "expected_deny": True, "repeatability": 2}})]
    decision = DecisionEngine().decide(candidate, attempts, expected_policy="deny", impact="Normal purchase control")
    assert decision.status != FinalStatus.CONFIRMED
