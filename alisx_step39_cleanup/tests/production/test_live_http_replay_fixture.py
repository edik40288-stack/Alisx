from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

from alisx.core.scope import ScopePolicy
import alisx.core.runtime_matrix as rm
from alisx.core.runtime_matrix import Matrix, MatrixRun, ExecutionProfile
from alisx.executor.safety_gate import SafetyGate
from alisx.executor.unified_executor import ExecutorStatus, UnifiedExecutor
from alisx.executor.replay_kpi import replay_kpis_from_attempts
from alisx.core.decision_contract import VerificationAttempt


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        body = json.dumps({"ok": True, "wallet": "wallet_victim_123", "owner_id": "victim_uuid"}).encode()
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args):
        return


def test_live_http_executor_produces_real_execution_and_kpi_signal(monkeypatch):
    monkeypatch.setattr(rm, "RUNTIME_MATRIX", Matrix(run=MatrixRun(network_enabled=True, live_execution=True, allow_http_live=True, profile=ExecutionProfile.LIVE_SAFE)))
    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        port = server.server_address[1]
        executor = UnifiedExecutor(SafetyGate(ScopePolicy(allowed_domains=["127.0.0.1"], allowed_schemes=["http"])))
        result = executor.execute({"method": "GET", "url": f"http://127.0.0.1:{port}/api/wallet/123", "headers": {}, "live_execution": True}, engine="production_fixture")
        assert result.status == ExecutorStatus.EXECUTED
        assert result.executed_check is True
        assert result.output["adapter_result"]["response_metadata"]["status_code"] == 200
        attempt = VerificationAttempt(
            attempt_id="attempt_live_fixture",
            engine="production_fixture",
            executed_check=True,
            reproducibility="replay_production_stable",
            details={"execution": result.to_dict()},
        )
        kpi = replay_kpis_from_attempts([attempt], [])
        assert kpi.execution_success == 1.0
        assert kpi.replay_stability >= 0.85
    finally:
        server.shutdown()
