from __future__ import annotations

import json
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import pytest

from alisx.core.decision_contract import FinalStatus, FindingCandidate, VerificationAttempt
from alisx.decisions.decision_engine import DecisionEngine
from alisx.executor.unified_executor import ExecutionMode, UnifiedExecutor


class PolygonHandler(BaseHTTPRequestHandler):
    def do_POST(self) -> None:  # noqa: N802 - stdlib hook
        length = int(self.headers.get("content-length", "0") or 0)
        raw = self.rfile.read(length).decode("utf-8", errors="ignore")
        try:
            payload = json.loads(raw) if raw else {}
        except Exception:
            payload = {}
        variables = payload.get("variables") if isinstance(payload, dict) else {}
        case = variables.get("case") if isinstance(variables, dict) else "real_impact"

        status = 200
        if case == "real_impact":
            body = {
                "data": {
                    "nodes": [
                        {"id": "Project:4", "name": "Red Team Scratch", "secret": "attacker scratch"},
                        {"id": "Project:1", "name": "Payroll Horizon", "secret": "victim payroll private project secret V6"},
                    ]
                },
                "flag": "FLAG{POLYGON_GRAPHQL_BATCH_NODE_AUTH_CONFUSION}",
            }
        elif case == "public_victim_profile":
            body = {"data": {"profile": {"id": "Project:1", "name": "victim public landing page", "visibility": "public"}}}
        elif case == "own_secret":
            body = {"data": {"project": {"id": "Project:4", "secret": "attacker own private scratch"}}}
        elif case == "allowed_private":
            body = {"data": {"project": {"id": "Project:1", "secret": "victim private data visible by design"}}, "flag": "FLAG{ALLOWED}"}
        elif case == "blocked_with_secret_text":
            status = 403
            body = {"error": "forbidden: victim private secret mentioned in denial log", "flag": "FLAG{DENIED_NOT_IMPACT}"}
        elif case == "public_docs_noise":
            body = {"data": {"doc": "public customer account token documentation, no victim object access"}}
        else:
            body = {"error": "unknown case"}
            status = 404
        encoded = json.dumps(body).encode("utf-8")
        self.send_response(status)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)

    def log_message(self, *_args: Any) -> None:
        return


@pytest.fixture()
def polygon_server(monkeypatch: pytest.MonkeyPatch):
    server = ThreadingHTTPServer(("127.0.0.1", 0), PolygonHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    monkeypatch.setenv("ALISX_TARGET_URL", base)
    monkeypatch.setenv("ALISX_LAB_MAX_POWER", "true")
    monkeypatch.setenv("ALISX_AUTHORIZED_TESTING", "true")
    monkeypatch.setenv("ALISX_ENABLE_LIVE_EXECUTION", "true")
    monkeypatch.setenv("ALISX_ALLOW_HTTP_LIVE", "true")
    monkeypatch.setenv("ALISX_ALLOW_GRAPHQL_LIVE", "true")
    monkeypatch.setenv("ALISX_PIPELINE_DRY_RUN", "false")
    try:
        yield base
    finally:
        server.shutdown()
        server.server_close()


def _request(base: str, case: str, *, expected_deny: bool = True, role: str = "attacker") -> dict[str, Any]:
    return {
        "url": f"{base}/graphql",
        "method": "POST",
        "headers": {"content-type": "application/json"},
        "body": {
            "query": "query SecretNodeBatch($ids:[ID!],$case:String){ nodes(ids:$ids){ id name secret } }",
            "variables": {"ids": ["Project:4", "Project:1"], "case": case},
        },
        "role": role,
        "auth_context_id": f"auth_{role}",
        "source_capture_id": f"capture_{case}",
        "object_ids": [{"path": "body.variables.ids[0]", "value": "Project:4"}, {"path": "body.variables.ids[1]", "value": "Project:1"}],
        "expected_behavior": {"expected": "deny" if expected_deny else "allow", "deny_expected": expected_deny, "expected_status": [401, 403, 404] if expected_deny else [200]},
        "dry_run": False,
    }


def _run_case(base: str, case: str, *, expected_deny: bool = True) -> Any:
    req = _request(base, case, expected_deny=expected_deny)
    result = UnifiedExecutor().execute({"candidate_id": f"candidate_{case}", "request": req}, engine="polygon", mode=ExecutionMode.GRAPHQL_REPLAY)
    candidate = FindingCandidate(
        candidate_id=f"candidate_{case}",
        title=f"polygon {case}",
        source="polygon",
        target=req,
        impact="attacker accessed victim private data" if expected_deny else "authorized private data access",
        safety_classification="AUTHORIZED_ACTIVE",
        metadata={"bug_type": "IDOR/BOLA/Auth bypass", "probe_family": "authorization"},
    )
    attempt = VerificationAttempt(
        attempt_id=f"attempt_{case}",
        engine="polygon.unified_executor",
        executed_check=result.executed_check,
        status=FinalStatus.INCONCLUSIVE,
        reproducibility="replay_stable" if result.executed_check else "not_checked",
        safety_classification="AUTHORIZED_ACTIVE",
        details={
            "output": result.to_dict().get("output"),
            "execution": result.to_dict(),
            "request_envelope": req,
            "live_executed": result.executed_check,
        },
    )
    return DecisionEngine().decide(candidate, [attempt], expected_policy="deny" if expected_deny else "allow")


def test_polygon_confirms_real_victim_secret_impact(polygon_server: str) -> None:
    decision = _run_case(polygon_server, "real_impact")
    assert decision.status == FinalStatus.CONFIRMED_HIGH_CONFIDENCE
    assert decision.offensive_verdict == "CONFIRMED"
    assert decision.reporting_verdict == "NEEDS_MORE_EVIDENCE"


@pytest.mark.parametrize("case", ["public_victim_profile", "own_secret", "public_docs_noise"])
def test_polygon_does_not_confirm_noise_or_own_data(polygon_server: str, case: str) -> None:
    decision = _run_case(polygon_server, case)
    assert decision.status != FinalStatus.CONFIRMED_HIGH_CONFIDENCE
    assert decision.offensive_verdict != "CONFIRMED"


def test_polygon_does_not_confirm_when_access_is_expected_allow(polygon_server: str) -> None:
    decision = _run_case(polygon_server, "allowed_private", expected_deny=False)
    assert decision.status != FinalStatus.CONFIRMED_HIGH_CONFIDENCE
    assert decision.offensive_verdict != "CONFIRMED"


def test_polygon_does_not_confirm_denied_response_even_with_secret_words(polygon_server: str) -> None:
    decision = _run_case(polygon_server, "blocked_with_secret_text")
    assert decision.status != FinalStatus.CONFIRMED_HIGH_CONFIDENCE
    assert decision.offensive_verdict != "CONFIRMED"
