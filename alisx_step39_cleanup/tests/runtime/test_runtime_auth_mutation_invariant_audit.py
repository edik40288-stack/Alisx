from __future__ import annotations

import json
from pathlib import Path

from tools.alisx_runtime_invariant_audit import audit


def _write(path: Path, obj):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, ensure_ascii=False), encoding="utf-8")


def test_audit_fails_when_401_reaches_replay_baseline(tmp_path):
    data = tmp_path / "data"
    _write(data / "input" / "capture.json", [{"role": "attacker", "url": "/api/me", "status": 401}])
    _write(data / "reports" / "REPLAY_HARNESS.json", {"baseline": {"role": "attacker", "url": "/api/me", "status": 401, "headers": {"cookie": "a=1"}}})
    findings, stats = audit(data)
    assert stats["verdict"] == "FAIL"
    assert any(f.code == "BAD_AUTH_USED_AFTER_CAPTURE" for f in findings)


def test_audit_fails_on_attacker_victim_cookie_mixing(tmp_path):
    data = tmp_path / "data"
    _write(data / "input" / "capture.json", [
        {"role": "attacker", "url": "/api/me", "status": 200, "headers": {"cookie": "sid=SAME"}},
        {"role": "victim", "url": "/api/me", "status": 200, "headers": {"cookie": "sid=SAME"}},
    ])
    _write(data / "reports" / "MUTATION_ENGINE.json", [])
    findings, stats = audit(data)
    assert stats["verdict"] == "FAIL"
    assert any(f.code == "ACTOR_COOKIE_MIXING" for f in findings)


def test_audit_warns_when_body_is_lost_in_graphql_replay(tmp_path):
    data = tmp_path / "data"
    _write(data / "input" / "capture.json", [{"role": "attacker", "url": "/graphql", "status": 200, "headers": {"cookie": "sid=A"}, "body": {"query": "query Me"}}])
    _write(data / "reports" / "REPLAY_HARNESS.json", {"baseline": {"role": "attacker", "url": "/graphql", "status": 200, "headers": {"cookie": "sid=A"}, "body": None}})
    findings, stats = audit(data)
    assert stats["verdict"] in {"WARN", "FAIL"}
    assert any(f.code == "BODY_LOST_IN_EXECUTABLE_STAGE" for f in findings)
