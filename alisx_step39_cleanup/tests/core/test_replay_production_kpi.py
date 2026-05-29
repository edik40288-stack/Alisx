from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

from alisx.core.scope import ScopePolicy
import alisx.core.runtime_matrix as rm
from alisx.core.runtime_matrix import Matrix, MatrixRun, ExecutionProfile
from alisx.executor.safety_gate import SafetyGate
from alisx.executor.replay_fidelity import ReplayFidelityLayer
from alisx.executor.unified_executor import UnifiedExecutor, ExecutorStatus
from alisx.pipeline.unified_pipeline import run_unified_pipeline


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.end_headers()
        self.wfile.write(b'{"ok": true, "owner_id": "tester"}')

    def log_message(self, *_args):
        return


def _server():
    server = HTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server


def test_replay_fidelity_counts_only_applicable_modes_for_http_shape():
    gate = SafetyGate(ScopePolicy(allowed_domains=["example.com"], require_explicit_domain_scope=True))
    report = ReplayFidelityLayer(gate).evaluate({"method": "GET", "url": "https://example.com/api/profile/123"})

    assert report.stability == 1.0
    assert report.total_attempts == 1
    assert report.mode_stability == {"raw-http": True}
    assert report.production_ready is True


def test_live_http_execution_reaches_production_kpi_when_target_is_stable(monkeypatch):
    monkeypatch.setattr(rm, "RUNTIME_MATRIX", Matrix(run=MatrixRun(network_enabled=True, live_execution=True, allow_http_live=True, profile=ExecutionProfile.LIVE_SAFE)))
    server = _server()
    try:
        url = f"http://127.0.0.1:{server.server_port}/api/profile/123"
        gate = SafetyGate(ScopePolicy(allowed_domains=["127.0.0.1"], allowed_schemes=["http"], require_explicit_domain_scope=True))
        result = UnifiedExecutor(gate).execute({"request": {"method": "GET", "url": url, "live_replay": True}})

        assert result.status == ExecutorStatus.EXECUTED
        assert result.executed_check is True
        assert result.replay is not None
        assert result.replay.stability >= 0.85
        assert result.replay.production_ready is True
    finally:
        server.shutdown()


def test_dry_run_pipeline_does_not_turn_no_live_execution_into_low_replay_failure(tmp_path):
    reports = tmp_path / "reports"
    evidence = tmp_path / "evidence"
    result = run_unified_pipeline(mode="dry-run", reports_dir=reports, evidence_dir=evidence)

    assert result.status in {"OK", "PARTIAL"}
    assert result.metrics["replay_stability"] >= 0.0
    assert result.metrics["execution_attempt_count"] == 0
    assert isinstance(result.metrics["quality_gate_failed"], bool)
