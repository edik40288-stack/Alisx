from __future__ import annotations

from alisx.nexus.replay.baseline_replayer import build_baseline_request


def test_replay_baseline_preserves_full_execution_envelope_when_candidate_baseline_missing():
    candidate = {
        "mutation_id": "m1",
        "target": {"endpoint": "http://127.0.0.1:8000/graphql", "method": "POST", "role": "attacker"},
        "mutated_request": {
            "url": "http://127.0.0.1:8000/graphql",
            "method": "POST",
            "headers": {"cookie": "lab_session=ok", "content-type": "application/json"},
            "body": {"query": "query X", "variables": {"ids": ["Project:1"]}},
        },
    }
    execution_result = {
        "request": {
            "url": "http://127.0.0.1:8000/graphql",
            "method": "POST",
            "headers": {"cookie": "lab_session=ok", "content-type": "application/json", "origin": "http://127.0.0.1:8000"},
            "body": {"query": "query X", "variables": {"ids": ["Project:4"]}},
        }
    }

    baseline = build_baseline_request(candidate, execution_result)

    assert baseline is not None
    assert baseline.headers["cookie"] == "lab_session=ok"
    assert baseline.headers["content-type"] == "application/json"
    assert baseline.body == {"query": "query X", "variables": {"ids": ["Project:4"]}}
    assert baseline.source == "baseline_full_envelope_preserved"
