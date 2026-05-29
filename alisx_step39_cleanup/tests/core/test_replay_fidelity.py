from __future__ import annotations

from alisx.core.safety_gate import SafetyEnv, SafetyGate
from alisx.core.scope import ScopePolicy
from alisx.executor.graphql_executor import GraphQLReplayExecutor
from alisx.executor.replay_fidelity import ReplayFidelityLayer


def _gate(active: bool = False) -> SafetyGate:
    return SafetyGate(
        ScopePolicy(allowed_domains=["example.com"], require_explicit_domain_scope=True),
        SafetyEnv(authorized_active_mode=active, allow_state_changing_tests=active),
    )


def test_replay_fidelity_passes_stable_browser_fetch_and_raw_http():
    report = ReplayFidelityLayer(_gate()).evaluate(
        {
            "id": "r1",
            "method": "GET",
            "url": "https://example.com/api/profile/123",
            "role": "attacker",
            "request_headers": {"accept": "application/json"},
        }
    )

    assert report.stability >= 0.80
    assert report.candidate_stage == "REPLAY_VALIDATED_CANDIDATE"
    assert report.passed_quality_gate is True


def test_replay_fidelity_holds_weak_candidate_at_replayable_candidate():
    report = ReplayFidelityLayer(_gate(active=True)).evaluate(
        {
            "id": "r2",
            "method": "POST",
            "url": "https://example.com/graphql",
            "role": "attacker",
            "json": {"operationName": "Viewer"},
        }
    )

    assert report.stability < 0.80
    assert report.candidate_stage == "REPLAYABLE_CANDIDATE"
    assert "REPLAY_WEAK" in report.reasons


def test_graphql_replay_reconstructs_preflight_envelope():
    envelope = GraphQLReplayExecutor().reconstruct_envelope(
        {
            "method": "POST",
            "url": "https://example.com/graphql",
            "json": {
                "operationName": "Viewer",
                "query": "query Viewer { viewer { id } }",
                "variables": {},
            },
            "headers": {"authorization": "Bearer x"},
        }
    )

    assert envelope["operationName"] == "Viewer"
    assert envelope["query"].startswith("query Viewer")
    assert envelope["variables"] == {}
    assert envelope["headers"]["content-type"] == "application/json"
    assert envelope["headers"]["x-apollo-operation-name"] == "Viewer"
    assert envelope["headers"]["apollo-require-preflight"] == "true"


def test_replay_fidelity_blocks_out_of_scope_before_replay():
    report = ReplayFidelityLayer(_gate()).evaluate({"method": "GET", "url": "https://evil.test/api", "role": "attacker"})

    assert report.candidate_stage == "BLOCKED"
    assert report.total_attempts == 0
    assert report.status.value == "BLOCKED_BY_SCOPE"

from alisx.executor.replay_kpi import replay_kpis_from_attempts, ReplayFailureCategory, classify_replay_failure
from alisx.core.decision_contract import VerificationAttempt, VerificationDecision, EvidenceRef, FinalStatus


def test_replay_fidelity_exposes_production_kpi_taxonomy():
    report = ReplayFidelityLayer(_gate(active=True)).evaluate(
        {
            "id": "r3",
            "method": "POST",
            "url": "https://example.com/graphql",
            "role": "attacker",
            "json": {"operationName": "Viewer"},
        }
    )

    data = report.to_dict()
    assert data["production_gate"] == "REPLAY_NOT_PRODUCTION_STABLE"
    assert data["failure_taxonomy"][ReplayFailureCategory.GRAPHQL_PAYLOAD_MISSING.value] >= 1
    assert data["mode_stability"]["graphql-aware"] is False
    assert "POST https://example.com/graphql" in data["replay_signature"]


def test_replay_kpi_report_tracks_three_main_kpis():
    attempts = [
        VerificationAttempt(
            attempt_id="a1",
            engine="replay",
            executed_check=True,
            reproducibility="replay_production_stable",
            details={"replay_fidelity": {"stability": 1.0, "reasons": []}},
        ),
        VerificationAttempt(
            attempt_id="a2",
            engine="replay",
            executed_check=False,
            reproducibility="REPLAY_WEAK",
            details={"replay_fidelity": {"stability": 0.25, "reasons": ["missing_graphql_query"]}},
        ),
    ]
    decisions = [
        VerificationDecision(
            status=FinalStatus.REFUTED,
            candidate_id="c1",
            reason="denied with evidence",
            evidence_refs=[EvidenceRef(ref_id="ev1")],
        ),
        VerificationDecision(status=FinalStatus.REFUTED, candidate_id="c2", reason="weak negative"),
    ]

    kpi = replay_kpis_from_attempts(attempts, decisions)

    assert kpi.replay_stability == 0.5
    assert kpi.execution_success == 0.5
    assert kpi.refuted_accuracy == 0.5
    assert kpi.failure_taxonomy[ReplayFailureCategory.GRAPHQL_PAYLOAD_MISSING.value] == 1
    assert "replay_stability_below_production_threshold" in kpi.warnings
    assert kpi.production_ready is False


def test_failure_classifier_groups_preflight_and_route_errors():
    assert classify_replay_failure("GraphQL CSRF/preflight block only") == ReplayFailureCategory.GRAPHQL_PREFLIGHT_MISSING
    assert classify_replay_failure("ROUTE_REPLAY_ERROR") == ReplayFailureCategory.ROUTE_REPLAY_ERROR
