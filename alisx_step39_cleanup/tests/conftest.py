from __future__ import annotations

"""Pytest safety defaults for ALISX.

Unit/regression tests must be offline by default.  Localhost fixtures are allowed
for explicit executor tests; external network is blocked unless a test is marked
``live_network`` and opts in via environment.
"""

import socket
from urllib.parse import urlparse

import pytest

_LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1"}
_LIVE_FLAGS = ("live_replay", "force_live", "require_live_replay", "live_execution", "live_execution_required")


def pytest_configure(config):
    config.addinivalue_line("markers", "live_network: test intentionally uses network")


@pytest.fixture(autouse=True)
def alisx_offline_by_default(monkeypatch, request):
    if request.node.get_closest_marker("live_network"):
        yield
        return

    # The shipped runtime matrix is intentionally max-power for authorized manual
    # runs. Unit/regression tests must be deterministic: external targets dry-run
    # by default, while localhost fixtures may run live when a test opts in or
    # explicitly configures a live runtime matrix.
    import alisx.core.runtime_matrix as runtime_matrix
    import alisx.executor.execution_policy as execution_policy

    def _host(req: dict) -> str:
        return (urlparse(str(req.get("url") or req.get("endpoint") or "")).hostname or "").lower().strip("[]")

    def _explicit_live(req: dict, metadata=None) -> bool:
        metadata = metadata or {}
        return any(bool(req.get(flag) or metadata.get(flag)) for flag in _LIVE_FLAGS)

    def _test_live_requested(req: dict, metadata=None) -> bool:
        host = _host(req)
        if _explicit_live(req, metadata):
            return True
        run = runtime_matrix.execution_values()
        return bool(run.network_enabled and run.live_execution and host in _LOCAL_HOSTS)

    def _test_force_dry_run(req: dict, metadata=None) -> bool:
        return not _test_live_requested(req, metadata)

    def _test_adapter_allowed(adapter: str, *, host: str = "", method: str = "GET"):
        run = runtime_matrix.execution_values()
        adapter_l = str(adapter or "").lower()
        host_l = str(host or "").lower().strip("[]")
        if not run.network_enabled:
            return False, "network_disabled"
        if host_l not in _LOCAL_HOSTS and not request.node.get_closest_marker("live_network"):
            return False, "external_network_disabled_in_tests"
        if adapter_l in {"raw-http", "raw_http"} and not run.allow_http_live:
            return False, "http_live_disabled"
        if "graphql" in adapter_l and not run.allow_graphql_live:
            return False, "graphql_live_disabled"
        if "browser" in adapter_l and not run.allow_browser_live:
            return False, "browser_live_disabled"
        if "race" in adapter_l and not run.allow_race_live:
            return False, "race_live_disabled"
        return True, "allowed_test_runtime"

    monkeypatch.setattr(runtime_matrix, "live_requested", _test_live_requested)
    monkeypatch.setattr(runtime_matrix, "force_dry_run", _test_force_dry_run)
    monkeypatch.setattr(runtime_matrix, "adapter_allowed", _test_adapter_allowed)
    monkeypatch.setattr(execution_policy, "live_requested", _test_live_requested)
    monkeypatch.setattr(execution_policy, "force_dry_run", _test_force_dry_run)
    monkeypatch.setattr(execution_policy, "adapter_allowed", _test_adapter_allowed)

    original_connect = socket.socket.connect

    def guarded_connect(self, address):
        host = ""
        if isinstance(address, tuple) and address:
            host = str(address[0]).lower().strip("[]")
        if host in _LOCAL_HOSTS or host.startswith("127."):
            return original_connect(self, address)
        raise AssertionError(f"external network disabled during tests: {address!r}")

    monkeypatch.setattr(socket.socket, "connect", guarded_connect)
    yield
