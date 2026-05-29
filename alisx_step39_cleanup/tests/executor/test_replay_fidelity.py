from __future__ import annotations

from alisx.core.scope import ScopePolicy
from alisx.executor.replay_fidelity import ReplayFidelityLayer, ReplaySnapshot, ReplayStatus
from alisx.executor.safety_gate import SafetyEnv, SafetyGate


def _gate(active: bool = False) -> SafetyGate:
    return SafetyGate(
        ScopePolicy(allowed_domains=["example.com"], require_explicit_domain_scope=True),
        SafetyEnv(authorized_active_mode=active, allow_state_changing_tests=active, explicit_authorized_mode=active),
    )


def test_rest_request_replayable_with_full_capture_snapshot():
    report = ReplayFidelityLayer(_gate()).evaluate(
        {
            "id": "rest-1",
            "method": "GET",
            "url": "https://example.com/api/profile",
            "headers": {"accept": "application/json", "x-csrf-token": "csrf-1"},
            "cookies_ref": "cookiejar:attacker",
            "browser_state": {"storage": "state-ref"},
        }
    )

    assert report.replay_result is not None
    assert report.replay_result.status == ReplayStatus.DRY_RUN
    assert report.replay_result.stable is True
    assert report.replay_result.adapter == "raw_http"
    assert report.snapshot is not None
    assert report.snapshot.cookies_ref == "cookiejar:attacker"
    assert report.snapshot.csrf == "csrf-1"
    assert report.snapshot.browser_state == {"storage": "state-ref"}


def test_graphql_request_replayable_and_operation_name_repaired():
    report = ReplayFidelityLayer(_gate(active=True)).evaluate(
        {
            "id": "gql-1",
            "method": "POST",
            "url": "https://example.com/graphql",
            "headers": {"content-type": "application/json"},
            "json": {
                "query": "query Viewer($userId: ID!) { user(id: $userId) { id } }",
                "variables": {"userId": "victim_1"},
            },
            "explicit_authorized_mode": True,
        }
    )

    assert report.replay_result is not None
    assert report.replay_result.status == ReplayStatus.DRY_RUN
    assert report.replay_result.adapter == "graphql_replay"
    assert report.graphql_envelope is not None
    assert report.graphql_envelope["operationName"] == "Viewer"
    assert report.graphql_envelope["variables"] == {"userId": "victim_1"}
    assert report.snapshot is not None
    assert report.snapshot.metadata["operation_name_repaired"] is True


def test_missing_body_for_stateful_rest_is_inconclusive_not_executed():
    report = ReplayFidelityLayer(_gate(active=True)).evaluate(
        {
            "id": "post-missing-body",
            "method": "POST",
            "url": "https://example.com/api/profile",
            "headers": {"content-type": "application/json"},
            "explicit_authorized_mode": True,
        }
    )

    assert report.status.value == "INCONCLUSIVE"
    assert report.replay_result is not None
    assert report.replay_result.status == ReplayStatus.INCONCLUSIVE
    assert report.replay_result.stable is False
    assert "missing_body_for_stateful_method" in report.reasons


def test_replay_snapshot_preserves_required_capture_fields():
    snapshot = ReplaySnapshot.from_capture(
        {
            "method": "POST",
            "url": "https://example.com/graphql",
            "headers": {"Content-Type": "application/json", "X-CSRF-Token": "abc"},
            "session_ref": "session:victim",
            "json": {"query": "mutation SaveThing { saveThing { id } }", "variables": {"id": "1"}},
            "storage_state": {"indexeddb": "ref"},
        }
    )

    assert snapshot.method == "POST"
    assert snapshot.content_type == "application/json"
    assert snapshot.cookies_ref == "session:victim"
    assert snapshot.csrf == "abc"
    assert snapshot.operation_name == "SaveThing"
    assert snapshot.graphql_variables == {"id": "1"}
    assert snapshot.browser_state == {"indexeddb": "ref"}
