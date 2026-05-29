from alisx.corpus.graphql_operation_store import GraphQLOperationStore, operation_from_request
from alisx.model.surface_map import build_surface_map


def test_surface_map_normalizes_duplicates_and_parses_query_params():
    endpoints = build_surface_map([
        {"id": "r1", "method": "GET", "url": "https://target.test/api/wallet/123?tab=history&tab=all", "headers": {"authorization": "Bearer x"}},
        {"id": "r2", "method": "GET", "url": "https://target.test/api/wallet/123?tab=history&tab=all"},
    ])
    assert len(endpoints) == 1
    ep = endpoints[0]
    assert ep["method"] == "GET"
    assert ep["host"] == "target.test"
    assert ep["path"] == "/api/wallet/123"
    assert ep["params"] == {"tab": ["history", "all"]}
    assert ep["auth_required_hint"] is True
    assert "authorization" in ep["families_candidates"]
    assert "view_123" not in ep["capability_candidates"]


def test_surface_map_marks_graphql_admin_debug_and_source_map_candidates():
    endpoints = build_surface_map([
        {"id": "gql", "method": "POST", "url": "https://target.test/graphql", "json": {"operationName": "GetPortfolioHistory", "query": "query GetPortfolioHistory { viewer { id } }", "variables": {}}},
        {"id": "admin", "method": "GET", "url": "https://target.test/admin/debug"},
        {"id": "map", "method": "GET", "url": "https://target.test/static/app.js.map"},
    ])
    by_path = {ep["path"]: ep for ep in endpoints}
    assert by_path["/graphql"]["graphql_endpoint"] is True
    assert "graphql" in by_path["/graphql"]["families_candidates"]
    assert by_path["/admin/debug"]["admin_debug_source_map_candidate"] is True
    assert by_path["/static/app.js.map"]["admin_debug_source_map_candidate"] is True


def test_graphql_operation_store_creates_executable_artifact_with_bindings_and_headers():
    request = {
        "id": "req-gql-1",
        "role": "victim",
        "method": "POST",
        "url": "https://target.test/graphql",
        "headers": {"Authorization": "Bearer redacted"},
        "json": {
            "operationName": "GetPortfolioHistory",
            "query": "query GetPortfolioHistory($userId: ID!, $walletId: ID!) { portfolio(userId: $userId, walletId: $walletId) { id } }",
            "variables": {"userId": "victim_uuid", "walletId": "wallet_id"},
        },
    }
    op = operation_from_request(request)
    assert op is not None
    assert op.operationName == "GetPortfolioHistory"
    assert op.kind == "query"
    assert op.safe_to_replay is True
    assert op.state_changing is False
    assert op.entity_bindings["variables.userId"] == "victim_uuid"
    assert op.entity_bindings["variables.walletId"] == "wallet_id"
    envelope = op.executable_envelope()
    assert envelope["operationName"] == "GetPortfolioHistory"
    assert envelope["headers"]["content-type"] == "application/json"
    assert envelope["headers"]["apollo-require-preflight"] == "true"
    assert envelope["headers"]["x-apollo-operation-name"] == "GetPortfolioHistory"


def test_graphql_operation_store_marks_mutations_not_safe_to_replay():
    store = GraphQLOperationStore()
    operations = store.add_many_from_requests([
        {
            "id": "mut",
            "role": "attacker",
            "method": "POST",
            "url": "https://target.test/graphql",
            "json": {"operationName": "UpdateKyc", "query": "mutation UpdateKyc { updateKyc { id } }", "variables": {}},
        }
    ])
    assert len(operations) == 1
    assert operations[0].kind == "mutation"
    assert operations[0].state_changing is True
    assert operations[0].safe_to_replay is False


def test_deep_surface_map_extracts_forms_buttons_routes_redirects_and_headers():
    endpoints = build_surface_map([
        {
            "id": "page-1",
            "url": "https://app.target.test/dashboard",
            "headers": {
                "Content-Security-Policy": "default-src 'self'",
                "Access-Control-Allow-Origin": "https://app.target.test",
                "Access-Control-Allow-Credentials": "true",
            },
            "forms": [{"method": "POST", "action": "/api/wallet/123/transfer", "fields": {"amount": "10", "wallet_id": "123"}}],
            "buttons": [{"method": "POST", "action": "/api/session/logout"}],
            "routes": ["/admin/users", {"method": "GET", "path": "/oauth/callback"}],
            "redirects": ["/login?next=/dashboard"],
        },
        {"id": "ws", "method": "GET", "url": "wss://app.target.test/socket"},
    ])
    by_path = {ep["path"]: ep for ep in endpoints}
    assert by_path["/api/wallet/123/transfer"]["form_endpoint"] is True
    assert by_path["/api/wallet/123/transfer"]["risk_class"] == "blocked_sensitive_mutation"
    assert "wallet_id" in by_path["/api/wallet/123/transfer"]["entity_slots"]
    assert by_path["/api/session/logout"]["button_endpoint"] is True
    assert by_path["/admin/users"]["route_endpoint"] is True
    assert by_path["/admin/users"]["admin_debug_source_map_candidate"] is True
    assert by_path["/oauth/callback"]["auth_flow"] is True
    assert by_path["/login"]["redirect_endpoint"] is True
    assert by_path["/dashboard"]["csp"]["content-security-policy"] == "default-src 'self'"
    assert by_path["/dashboard"]["cors"]["access-control-allow-credentials"] == "true"
    assert by_path["/socket"]["websocket_endpoint"] is True


def test_every_surface_endpoint_has_required_deep_surface_fields():
    endpoints = build_surface_map([
        {"id": "api", "method": "GET", "url": "https://api.target.test/api/profile?id=123", "headers": {"Authorization": "Bearer x"}},
        {"id": "asset", "method": "GET", "url": "https://target.test/static/app.js.map"},
        {"id": "gql", "method": "POST", "url": "https://target.test/graphql", "json": {"query": "query { viewer { id } }"}},
    ])
    for endpoint in endpoints:
        assert endpoint["method"]
        assert endpoint["url"]
        assert endpoint["path"]
        assert endpoint["risk_class"]
        assert endpoint["risk"] == endpoint["risk_class"]
        assert endpoint["source"]
        assert endpoint["capability_candidates"]
        assert endpoint["state_classes"]
        assert isinstance(endpoint["entity_slots"], list)
    assert any(ep["api_host"] for ep in endpoints)
    assert any(ep["source_map_candidate"] for ep in endpoints)
    assert any(ep["graphql_endpoint"] for ep in endpoints)
