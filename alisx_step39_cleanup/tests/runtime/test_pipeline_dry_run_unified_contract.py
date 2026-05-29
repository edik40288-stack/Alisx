from __future__ import annotations

from pathlib import Path

from alisx.corpus.graphql_operation_store import GraphQLOperationStore
from alisx.engines.graphql_api.engine import GraphQLAPIEngine


def test_graphql_operations_preserve_pipeline_dry_run_into_engine_probes(monkeypatch):
    monkeypatch.setenv("ALISX_LAB_MAX_POWER", "1")
    monkeypatch.setenv("ALISX_TARGET_URL", "https://shop.example")

    req = {
        "id": "gql-dry",
        "method": "POST",
        "url": "https://shop.example/graphql",
        "role": "attacker",
        "headers": {"content-type": "application/json"},
        "body": {"query": "mutation Approve($id:ID!){ approveOrder(id:$id){ id ownerId }}", "variables": {"id": "100"}},
        "dry_run": True,
        "offline": True,
    }
    store = GraphQLOperationStore()
    ops = store.add_many_from_requests([req])
    assert ops[0].metadata["dry_run"] is True

    probes = GraphQLAPIEngine().plan(requests=[req], graphql_operations=[op.to_dict() for op in ops])
    assert probes
    assert all(p.request.get("dry_run") is True for p in probes if "graphql" in str(p.request.get("url", "")))
    assert all(p.request.get("offline") is True for p in probes if "graphql" in str(p.request.get("url", "")))
