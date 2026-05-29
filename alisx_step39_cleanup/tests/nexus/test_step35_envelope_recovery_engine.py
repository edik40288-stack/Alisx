from __future__ import annotations

import json
from pathlib import Path

from alisx.nexus.replay import run_replay_harness
from alisx.nexus.replay.envelope_resolver import CanonicalEnvelopeResolver
from alisx.nexus.replay.replay_case import ReplayRequestSpec
from alisx.nexus.replay.cross_account_replayer import build_cross_account_request


def _write_capture(path: Path, role: str, method: str, url: str, cookie: str, body=None):
    path.write_text(json.dumps({
        "capture_role": role,
        "request": {
            "method": method,
            "url": url,
            "headers": {"cookie": cookie, "content-type": "application/json", "origin": "http://127.0.0.1:8000"},
            "body": body,
        },
        "response": {"status": 200},
    }), encoding="utf-8")


def test_envelope_resolver_recovers_empty_baseline_from_capture(tmp_path, monkeypatch):
    input_dir = tmp_path / "input"; reports = tmp_path / "reports"; proofs = tmp_path / "proofs"
    input_dir.mkdir(); reports.mkdir(); proofs.mkdir()
    _write_capture(input_dir / "attacker_graphql.json", "attacker", "POST", "http://127.0.0.1:8000/graphql", "lab_session=attacker", {"query": "query X", "variables": {"ids": ["Project:4"]}})
    _write_capture(input_dir / "victim_graphql.json", "victim", "POST", "http://127.0.0.1:8000/graphql", "lab_session=victim", {"query": "query X", "variables": {"ids": ["Project:1"]}})
    (reports / "EXECUTION_RESULTS.json").write_text(json.dumps({"results": [{
        "execution_id": "e1", "mutation_id": "m1", "target_url": "http://127.0.0.1:8000/graphql", "method": "POST",
        "request": {}, "response": {"status_code": 200}, "required_actor": "attacker",
    }]}), encoding="utf-8")
    (reports / "MUTATION_ENGINE.json").write_text(json.dumps({"candidates": [{
        "mutation_id": "m1", "target": {"endpoint": "http://127.0.0.1:8000/graphql", "method": "POST", "role": "attacker"},
        "field_path": "variables.ids[0]", "original_preview": "Project:4",
        "mutated_request": {"url": "http://127.0.0.1:8000/graphql", "method": "POST", "headers": {"cookie": "lab_session=attacker"}, "body": {"query": "query X", "variables": {"ids": ["Project:1"]}}},
        "proof_requirements": {"cross_account_required": True},
    }]}), encoding="utf-8")
    monkeypatch.setenv("ALISX_LAB_MAX_POWER", "false")
    monkeypatch.setenv("ALISX_REPLAY_HARNESS_LIVE", "false")
    report = run_replay_harness(input_dir=input_dir, reports_dir=reports, proofs_dir=proofs, top=1)
    case = report["cases"][0]
    assert case["baseline"]["headers"]["cookie"] == "lab_session=attacker"
    assert case["baseline"]["body"]["variables"]["ids"] == ["Project:4"]
    assert case["cross_account"]["headers"]["cookie"] == "lab_session=victim"
    assert report["envelope_recovery"]["baseline_empty_count"] == 0
    assert report["envelope_recovery"]["cross_account_empty_count"] == 0


def test_cross_account_uses_opposite_actor_session(tmp_path):
    input_dir = tmp_path / "input"; input_dir.mkdir()
    _write_capture(input_dir / "attacker.json", "attacker", "POST", "http://127.0.0.1:8000/graphql", "lab_session=attacker", {"query": "q"})
    _write_capture(input_dir / "victim.json", "victim", "POST", "http://127.0.0.1:8000/graphql", "lab_session=victim", {"query": "q"})
    resolver = CanonicalEnvelopeResolver.from_input_dirs(input_dir)
    mutation = ReplayRequestSpec(kind="mutation", url="http://127.0.0.1:8000/graphql", method="POST", headers={"cookie": "lab_session=attacker"}, body={"query": "q"}, actor="attacker")
    cross = build_cross_account_request(mutation, actor_hint="victim_or_owner", resolver=resolver)
    assert cross is not None
    assert cross.actor == "victim"
    assert cross.headers["cookie"] == "lab_session=victim"
