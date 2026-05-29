from __future__ import annotations

import json
from pathlib import Path

from alisx.core.decision_contract import FinalStatus, DECISION_ENGINE_AUTHORITY
from alisx.reporting.runtime_confirmation_bridge import synthesize_runtime_confirmed_decisions


def _write_graphql_fixture(tmp_path: Path, *, lifecycle: bool = True, readback: bool = True, final_decision: str = "INCONCLUSIVE") -> None:
    (tmp_path / "EXECUTION_RESULTS.json").write_text(json.dumps({
        "results": [{
            "execution_id": "exec-gql-flag-1",
            "mutation_id": "gqlmut-node-auth-1",
            "target_url": "http://127.0.0.1:8000/graphql",
            "method": "POST",
            "dry_run": False,
            "status": "EXECUTED",
            "required_actor": "attacker",
            "safe_replay_count": 2,
            "response": {
                "status_code": 200,
                "body_preview": "{\"data\":{\"nodes\":[{\"id\":\"Project:4\",\"secret\":\"attacker scratch\"},{\"id\":\"Project:1\",\"secret\":\"victim payroll private project secret V6\"}]},\"flag\":\"FLAG{V6_GRAPHQL_BATCH_NODE_AUTH_CONFUSION}\"}",
            },
            "request": {
                "url": "http://127.0.0.1:8000/graphql",
                "method": "POST",
                "headers": {"cookie": "lab_session=attacker; tenant_ctx=attacker; remember_hint=attacker"},
                "body": {"variables": {"ids": ["Project:4", "Project:1"]}},
            },
            "evidence": {"target_identity": {"role": "attacker"}},
        }]
    }), encoding="utf-8")
    if lifecycle:
        (tmp_path / "TASK_LIFECYCLE_TRACE.json").write_text(json.dumps({
            "rows": [{
                "task_id": "task-gql-flag-1",
                "method": "POST",
                "url": "http://127.0.0.1:8000/graphql",
                "actor": "attacker",
                "executor_status": "EXECUTED",
                "live_executed": True,
                "live_replay_observed": True,
                "readback_status": "READBACK_VERIFIED" if readback else "READBACK_NOT_VERIFIED",
                "readback_verified": readback,
                "final_decision": final_decision,
            }]
        }), encoding="utf-8")


def test_graphql_flag_execution_promotes_to_confirmed(tmp_path: Path) -> None:
    _write_graphql_fixture(tmp_path, lifecycle=True, readback=True)

    decisions = synthesize_runtime_confirmed_decisions(tmp_path)

    assert len(decisions) == 1
    assert decisions[0].status == FinalStatus.CONFIRMED
    assert decisions[0].executed_check is True
    assert decisions[0].attempts[0].details["observation"]["readback_verified"] is True


def test_execution_result_with_flag_has_evidence_refs(tmp_path: Path) -> None:
    _write_graphql_fixture(tmp_path, lifecycle=True, readback=True)

    decision = synthesize_runtime_confirmed_decisions(tmp_path)[0]
    refs = [ref.ref_id for ref in decision.evidence_refs]
    paths = [ref.path for ref in decision.evidence_refs]

    assert any("runtime_receipt:graphql_flag_exec-gql-flag-1" in ref for ref in refs)
    assert any(path and path.endswith("EXECUTION_RESULTS.json") for path in paths)
    assert decision.attempts[0].evidence_refs
    assert "TASK_LIFECYCLE_TRACE.json" in json.dumps(decision.attempts[0].details)


def test_confirmed_requires_lifecycle_and_decision_sync(tmp_path: Path) -> None:
    _write_graphql_fixture(tmp_path, lifecycle=False)
    assert synthesize_runtime_confirmed_decisions(tmp_path) == []

    _write_graphql_fixture(tmp_path, lifecycle=True, readback=False)
    assert synthesize_runtime_confirmed_decisions(tmp_path) == []

    _write_graphql_fixture(tmp_path, lifecycle=True, readback=True)
    decision = synthesize_runtime_confirmed_decisions(tmp_path)[0]
    assert decision.final_authority == DECISION_ENGINE_AUTHORITY
    assert decision.status == FinalStatus.CONFIRMED
