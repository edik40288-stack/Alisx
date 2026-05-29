from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from alisx.core.decision_contract import (
    EvidenceRef,
    FinalStatus,
    FindingCandidate,
    VerificationAttempt,
    adapt_legacy_status,
)
from alisx.core.noise_control import assess_candidate
from alisx.core.safety_gate import SafetyEnv, SafetyGate
from alisx.core.scope import ScopePolicy
from alisx.data_sources.kev_loader import KEVRecord
from alisx.decisions.decision_engine import DecisionEngine
from alisx.engines.cve_kev.engine import CVEKEVEngine
from alisx.engines.graphql_api.engine import GraphQLAPIEngine
from alisx.engines.misconfig.engine import MisconfigurationEngine, MisconfigProbeType
from alisx.executor.unified_executor import UnifiedExecutor
from alisx.reporting.report_builder import ReportBuilder
from alisx.verification.orchestrator import EngineSpec, VerificationBudget, VerificationOrchestrator
from alisx.verification.scheduler import VerificationScheduler


def _candidate(candidate_id: str = "cand") -> FindingCandidate:
    return FindingCandidate(
        candidate_id=candidate_id,
        title="historical regression candidate",
        impact="foreign private object exposure",
        safety_classification="SAFE_READ",
    )


def _scoped_executor() -> UnifiedExecutor:
    scope = ScopePolicy(allowed_domains=["target.test"], allowed_schemes=["https"])
    return UnifiedExecutor(SafetyGate(scope, SafetyEnv()))


def test_proof_ready_never_becomes_confirmed():
    assert adapt_legacy_status("proof_ready") == FinalStatus.INCONCLUSIVE
    decision = DecisionEngine().decide(
        _candidate("proof_ready_regression"),
        [VerificationAttempt(
            attempt_id="proofish",
            engine="legacy_proof_core",
            executed_check=False,
            status=adapt_legacy_status("proof_ready"),
            evidence_refs=[EvidenceRef(ref_id="ev_proofish")],
            reproducibility="not_checked",
            safety_classification="SAFE_READ",
        )],
    )
    assert decision.status == FinalStatus.INCONCLUSIVE


def test_high_noise_ratio_reduces_expansion_and_nonce_only_diff_creates_no_finding():
    candidate = {
        "url": "https://target.test/_next/static/app.abcd1234.js?buildId=old&nonce=one",
        "method": "GET",
        "role_differential": True,
        "semantic_diff": {"only_nonce_diff": True},
    }
    assessment = assess_candidate(candidate, diff=candidate["semantic_diff"])
    assert assessment.only_nonce_diff is True
    assert assessment.should_create_finding is False
    assert assessment.queue == "low"
    assert VerificationScheduler().schedule([candidate]) == []


@dataclass
class DummyBlockedResult:
    probes: list
    attempts: list
    decisions: list
    metrics: dict


def test_executor_blocked_count_100_is_not_successful_run():
    class BlockedEngine:
        def run(self):
            attempts = [
                VerificationAttempt(
                    attempt_id=f"blocked_{i}",
                    engine="blocked_engine",
                    executed_check=False,
                    status=FinalStatus.BLOCKED_BY_SAFETY,
                    reproducibility="not_checked",
                    safety_classification="DESTRUCTIVE_BLOCKED",
                )
                for i in range(100)
            ]
            decisions = [DecisionEngine().decide(_candidate(f"blocked_{i}"), [attempts[i]]) for i in range(100)]
            return DummyBlockedResult([], attempts, decisions, {"successful_run": False})

    spec = EngineSpec("blocked", lambda ex, de, es: BlockedEngine(), lambda engine, ctx: engine.run())
    result = VerificationOrchestrator(engine_specs=[spec], budget=VerificationBudget(max_requests_per_engine=100)).run({})
    assert result.metrics["blocked_count"] == 100
    assert result.metrics["requests_executed"] == 0
    assert result.metrics["confirmed_count"] == 0
    assert not result.metrics.get("successful_run", False)


def test_graphql_missing_payload_is_inconclusive_or_error_not_finding():
    engine = GraphQLAPIEngine(executor=_scoped_executor(), decision_engine=DecisionEngine())
    result = engine.run(
        graphql_operations=[{
            "operation_id": "missing_payload",
            "role": "attacker",
            "endpoint": "https://target.test/graphql",
            "operationName": "MissingPayload",
            "kind": "query",
            "query": "",
            "variables": {},
            "headers_required": {},
            "safe_to_replay": True,
            "state_changing": False,
        }]
    )
    assert all(d.status in {FinalStatus.INCONCLUSIVE, FinalStatus.ERROR} for d in result.decisions)
    assert all(d.status != FinalStatus.CONFIRMED for d in result.decisions)


def test_same_response_public_routes_are_refuted():
    attempt = VerificationAttempt(
        attempt_id="same_public",
        engine="decision_regression",
        executed_check=True,
        status=FinalStatus.INCONCLUSIVE,
        evidence_refs=[EvidenceRef(ref_id="ev_same_public")],
        reproducibility="replay_stable",
        safety_classification="SAFE_READ",
        details={"observation": {"same_public_response": True, "status_code": 200}},
    )
    decision = DecisionEngine().decide(_candidate("same_public"), [attempt])
    assert decision.status == FinalStatus.REFUTED
    assert decision.reason == "same_public_response"


def test_role_differential_without_owner_or_capability_breach_is_inconclusive():
    attempt = VerificationAttempt(
        attempt_id="role_diff",
        engine="decision_regression",
        executed_check=True,
        status=FinalStatus.INCONCLUSIVE,
        evidence_refs=[EvidenceRef(ref_id="ev_role_diff")],
        reproducibility="repeatable",
        safety_classification="SAFE_READ",
        details={"observation": {"role_differential": True, "actual_unauthorized_access": True, "repeatability": 2}},
    )
    decision = DecisionEngine().decide(_candidate("role_diff"), [attempt])
    assert decision.status == FinalStatus.INCONCLUSIVE
    assert decision.reason == "missing_owner_or_capability_marker"


def test_forced_victim_object_denied_is_refuted():
    attempt = VerificationAttempt(
        attempt_id="forced_denied",
        engine="authorization",
        executed_check=True,
        status=FinalStatus.INCONCLUSIVE,
        evidence_refs=[EvidenceRef(ref_id="ev_forced_denied")],
        reproducibility="replay_stable",
        safety_classification="SAFE_READ",
        details={"observation": {"status_code": 403, "owner_marker_observed": False}},
    )
    decision = DecisionEngine().decide(_candidate("forced_denied"), [attempt])
    assert decision.status == FinalStatus.REFUTED
    assert decision.reason == "unauthorized_status"


def test_private_body_never_enters_public_report(tmp_path: Path):
    private_ref = EvidenceRef(
        ref_id="ev_private_body",
        kind="http_body",
        path=str(tmp_path / "private" / "full_body.json"),
        private=True,
        metadata={"body_sample": "secret token should be redacted", "cookie": "sid=secret"},
    )
    decision = DecisionEngine().decide(
        _candidate("private_body"),
        [VerificationAttempt(
            attempt_id="private_body_attempt",
            engine="authorization",
            executed_check=True,
            status=FinalStatus.INCONCLUSIVE,
            evidence_refs=[private_ref],
            reproducibility="repeatable",
            safety_classification="SAFE_READ",
            details={"observation": {"expected_deny": True, "actual_unauthorized_access": True, "owner_marker_observed": True, "repeatability": 2}},
        )],
    )
    ReportBuilder(tmp_path / "reports").build(decisions=[decision], run_id="private_body_regression")
    public_blob = "\n".join(p.read_text(encoding="utf-8") for p in (tmp_path / "reports").iterdir() if p.is_file())
    assert "full_body.json" not in public_blob
    assert "sid=secret" not in public_blob
    assert "secret token should be redacted" not in public_blob
    evidence_index = json.loads((tmp_path / "reports" / "evidence_index.json").read_text(encoding="utf-8"))
    assert evidence_index[0]["path"] is None


def test_version_only_cve_is_not_confirmed():
    engine = CVEKEVEngine(
        executor=_scoped_executor(),
        decision_engine=DecisionEngine(),
        kev_records=[KEVRecord(cve_id="CVE-2099-0002", component="demo-lib", affected_versions=["1.2.3"], safe_verification=["GET metadata"])],
    )
    result = engine.run(
        components=[{"component": "demo-lib", "version": "1.2.3", "confidence": 0.95}],
        requests=[{"id": "home", "method": "GET", "url": "https://target.test/", "response_body": "public"}],
    )
    assert result.probes
    assert all(d.status != FinalStatus.CONFIRMED for d in result.decisions)
    assert any(a.details["observation"].get("version_only_match") for a in result.attempts)


def test_cors_without_credentials_and_private_response_not_confirmed():
    engine = MisconfigurationEngine(executor=_scoped_executor(), decision_engine=DecisionEngine())
    result = engine.run(requests=[{
        "id": "cors_no_creds",
        "method": "GET",
        "url": "https://target.test/api/account/me",
        "response_headers": {
            "Access-Control-Allow-Origin": "https://attacker.invalid",
            "Access-Control-Allow-Credentials": "false",
        },
        "response_body": '{"account_id":"acct_1","email":"victim@example.com"}',
    }])
    cors_attempts = [a for a in result.attempts if a.details["probe"]["probe_type"] == MisconfigProbeType.CORS_REFLECTION.value]
    assert cors_attempts == []
    assert all(d.status != FinalStatus.CONFIRMED for d in result.decisions)
