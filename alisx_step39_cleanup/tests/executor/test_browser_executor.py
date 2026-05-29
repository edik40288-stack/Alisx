from __future__ import annotations

from alisx.engines.frontend_client_trust.engine import FrontendClientTrustEngine, FrontendClientTrustProbeType
from alisx.executor.browser_executor import BrowserReplayExecutor, BrowserSnapshot


def _html() -> str:
    return """
    <html>
      <body>
        <form method="post" action="/api/profile/update">
          <input name="display_name">
          <input type="hidden" name="csrf" value="token">
        </form>
        <button id="save" disabled>Save profile</button>
        <button id="danger" data-action="/api/wallet/withdraw" disabled>Withdraw</button>
        <a href="/admin/users" hidden>Admin users</a>
        <script>
          const hiddenRoute = '/settings/billing';
          localStorage.getItem('role');
          sessionStorage.setItem('featureFlags', 'x');
          window.featureFlags = {adminExport: false};
        </script>
      </body>
    </html>
    """


def test_snapshot_extracts_forms() -> None:
    snapshot = BrowserSnapshot.from_html(_html(), url="https://example.com/app")
    assert snapshot.forms
    assert snapshot.forms[0]["method"] == "POST"
    assert "display_name" in snapshot.forms[0]["fields"]
    assert "csrf" in snapshot.forms[0]["hidden_fields"]


def test_snapshot_extracts_disabled_buttons() -> None:
    snapshot = BrowserSnapshot.from_html(_html(), url="https://example.com/app")
    labels = {button["label"]: button for button in snapshot.buttons}
    assert labels["Save profile"]["disabled"] is True
    assert labels["Withdraw"]["destructive_candidate"] is True


def test_snapshot_extracts_hidden_routes_and_storage() -> None:
    snapshot = BrowserSnapshot.from_html(_html(), url="https://example.com/app")
    assert any("/admin/users" in route for route in snapshot.hidden_routes)
    assert any("/settings/billing" in route for route in snapshot.routes)
    assert "role" in snapshot.storage_keys
    assert "featureFlags" in snapshot.storage_keys


def test_fetch_in_page_does_not_execute_destructive_clicks() -> None:
    executor = BrowserReplayExecutor()
    result = executor.fetch_in_page_replay({
        "url": "https://example.com/api/wallet/withdraw",
        "method": "POST",
        "html": _html(),
        "live_execute": True,
    })
    assert result.success is False
    assert result.reason == "destructive_browser_action_blocked"
    assert result.to_dict()["destructive_clicks_executed"] is False
    assert result.browser_snapshot is not None


def test_frontend_client_trust_engine_gets_dom_semantic_data() -> None:
    executor = BrowserReplayExecutor()
    snapshot = executor.snapshot_dom({"url": "https://example.com/app", "html": _html()})
    engine = FrontendClientTrustEngine()
    probes = engine.plan(semantic_diffs=[snapshot.to_dict()])
    assert probes
    assert probes[0].probe_type in {
        FrontendClientTrustProbeType.DOM_STATE_SEMANTIC_DIFF,
        FrontendClientTrustProbeType.DISABLED_BUTTON_ONLY,
        FrontendClientTrustProbeType.CLIENT_SIDE_ROLE_ENFORCEMENT,
    }
    assert probes[0].metadata["semantic_diff"]["buttons"]
