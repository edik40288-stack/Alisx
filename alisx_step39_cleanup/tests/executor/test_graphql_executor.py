from __future__ import annotations

from alisx.corpus.graphql_operation_store import GraphQLOperationStore, operation_from_request
from alisx.executor.graphql_executor import GraphQLReplayExecutor


def _readonly_request(headers=None):
    return {
        "method": "POST",
        "url": "https://example.com/graphql",
        "headers": headers or {"authorization": "Bearer attacker"},
        "json": {
            "operationName": "GetWallet",
            "query": "query GetWallet($walletId: ID!) { wallet(id: $walletId) { id ownerId balance } }",
            "variables": {"walletId": "wallet_attacker"},
        },
        "dry_run": True,
    }


def test_readonly_query_executes_as_dry_run_envelope():
    result = GraphQLReplayExecutor().graphql_aware_replay(_readonly_request(), dry_run=True)

    data = result.to_dict()
    assert data["success"] is True
    assert data["status"] == "DRY_RUN"
    assert data["operation"] == "GetWallet"
    assert data["metadata"]["readonly_validated"] is True
    assert data["executor_can_confirm"] is False


def test_mutation_blocked_by_default_before_post():
    result = GraphQLReplayExecutor().graphql_aware_replay(
        {
            "method": "POST",
            "url": "https://example.com/graphql",
            "json": {
                "operationName": "Withdraw",
                "query": "mutation Withdraw($amount: Int!) { withdraw(amount: $amount) { id } }",
                "variables": {"amount": 100},
            },
            "dry_run": True,
        }
    )

    data = result.to_dict()
    assert data["success"] is False
    assert data["status"] == "BLOCKED_BY_SAFETY"
    assert data["reason"] == "mutation_blocked_by_default"
    assert data["metadata"]["safe_to_post"] is False


def test_missing_apollo_header_repaired():
    result = GraphQLReplayExecutor().graphql_aware_replay(_readonly_request(headers={"content-type": "application/json"}), dry_run=True)

    data = result.to_dict()
    assert data["envelope"]["headers"]["apollo-require-preflight"] == "true"
    assert "add_apollo_require_preflight" in data["metadata"]["repairs"]


def test_variable_swap_generated_and_refuted_when_marker_not_visible():
    result = GraphQLReplayExecutor().graphql_aware_replay(
        {**_readonly_request(), "owner_markers": ["victim_secret_marker"]},
        dry_run=True,
        variable_replacements={"variables.walletId": "wallet_victim"},
    )

    data = result.to_dict()
    assert data["variables_swapped"] is True
    assert data["envelope"]["variables"]["walletId"] == "wallet_victim"
    assert data["owner_marker_visible"] is False
    assert data["result"] == "REFUTED"


def test_operation_store_recovers_readonly_and_swap_candidates():
    store = GraphQLOperationStore()
    artifact = store.add_from_request(_readonly_request())

    assert artifact is not None
    assert artifact.operationName == "GetWallet"
    assert artifact.safe_to_replay is True
    assert store.readonly_operations()[0].operationName == "GetWallet"
    assert store.variable_swap_candidates("wallet_id")[0]["probe_type"] == "graphql_variable_swap"


def test_safe_introspection_and_batch_require_readonly_payloads():
    executor = GraphQLReplayExecutor()
    intro = executor.safe_introspection_request("https://example.com/graphql")
    batch = executor.small_batch_test([
        intro,
        {"query": "mutation Bad { deleteUser(id: 1) { id } }", "variables": {}, "headers": {}},
    ])

    assert "__schema" in intro["query"]
    assert len(batch["batch"]) == 1
    assert batch["safe_to_post"] is False
    assert "mutation_blocked_by_default" in batch["blocked"]


def test_operation_from_request_repairs_missing_operation_name_from_query():
    op = operation_from_request(
        {
            "url": "https://example.com/graphql",
            "json": {"query": "query Viewer { viewer { id } }", "variables": {}},
        }
    )

    assert op is not None
    assert op.operationName == "Viewer"
