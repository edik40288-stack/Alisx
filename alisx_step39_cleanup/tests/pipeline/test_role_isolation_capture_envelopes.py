import json
from pathlib import Path

from alisx.pipeline.unified_pipeline import UnifiedPipeline
from alisx.organism.run_context import RunContext
from alisx.corpus.request_canonicalizer import canonicalize_corpus
from alisx.model.entity_warehouse import build_entity_warehouse


def _envelope(role: str, session: str, obj: str, cookie: str) -> dict:
    return {
        "alis_schema": "traffic_envelope_v1",
        "capture_role": role,
        "session_id": session,
        "profile_id": f"profile_{role}",
        "request": {
            "url": f"http://lab.local/api/orders/{obj}",
            "method": "GET",
            "headers": {"cookie": cookie},
            "body": None,
        },
        "response": {
            "status": 200,
            "headers": {"content-type": "application/json"},
            "body": {"order_id": obj, "owner_id": role, "status": "draft"},
        },
        "capture_context": {"kind": "api", "role": role},
    }


def test_dual_browser_envelopes_load_with_separate_roles(tmp_path: Path):
    input_dir = tmp_path / "input"
    input_dir.mkdir()
    (input_dir / "001_attacker_api.json").write_text(json.dumps(_envelope("attacker", "atk-session", "10001", "sid=atk")), encoding="utf-8")
    (input_dir / "002_victim_api.json").write_text(json.dumps(_envelope("victim", "vic-session", "20002", "sid=vic")), encoding="utf-8")

    loaded = UnifiedPipeline._load_requests_from_path(input_dir)

    assert {r["role"] for r in loaded} == {"attacker", "victim"}
    assert {r["session_id"] for r in loaded} == {"atk-session", "vic-session"}
    assert {r["profile_id"] for r in loaded} == {"profile_attacker", "profile_victim"}
    assert all(r["capture_role"] == r["role"] for r in loaded)


def test_canonicalizer_does_not_merge_attacker_and_victim_same_route(tmp_path: Path):
    requests = [
        {
            "url": "http://lab.local/api/orders/12345",
            "method": "GET",
            "capture_role": "attacker",
            "headers": {"cookie": "sid=atk"},
            "response_body": {"order_id": "12345", "owner_id": "attacker"},
        },
        {
            "url": "http://lab.local/api/orders/12345",
            "method": "GET",
            "capture_role": "victim",
            "headers": {"cookie": "sid=vic"},
            "response_body": {"order_id": "12345", "owner_id": "victim"},
        },
    ]

    corpus = canonicalize_corpus(requests)

    assert len(corpus.requests) == 2
    assert {r.role for r in corpus.requests} == {"attacker", "victim"}
    assert len({r.dedupe_key for r in corpus.requests}) == 2


def test_entity_warehouse_uses_actor_role_not_object_owner_value():
    result = build_entity_warehouse([
        {
            "url": "http://lab.local/api/orders/20002",
            "method": "GET",
            "capture_role": "victim",
            "owner": "user-actual-owner-id",
            "response_body": {"order_id": "20002", "owner_id": "user-actual-owner-id"},
        }
    ])

    owners = {e["owner_role"] for e in result["entities"]}
    assert owners == {"victim"}
    assert "user-actual-owner-id" not in owners
