from alisx.model.entity_warehouse import build_entity_warehouse


def test_entity_warehouse_extracts_typed_entities_and_groups_by_role():
    result = build_entity_warehouse([
        {
            "id": "atk-1",
            "role": "attacker",
            "method": "GET",
            "url": "https://target.test/api/wallet/wallet_atk_123?user_id=user_atk_1",
            "response_body": {"wallet_id": "wallet_atk_123", "account_id": "acct_atk_456", "email": "attacker@example.test"},
        },
        {
            "id": "vic-1",
            "role": "victim",
            "method": "GET",
            "url": "https://target.test/api/wallet/wallet_vic_999",
            "response_body": {"wallet_id": "wallet_vic_999", "transaction_id": "txn_vic_777", "tenant_id": "org_12345"},
        },
    ])
    entities = result["entities"]
    assert any(e["value"] == "wallet_atk_123" and e["type"] == "wallet_id" and e["owner_role"] == "attacker" for e in entities)
    assert any(e["value"] == "wallet_vic_999" and e["type"] == "wallet_id" and e["owner_role"] == "victim" for e in entities)
    assert result["groups"]["attacker_entities"]
    assert result["groups"]["victim_entities"]


def test_graphql_variables_are_entity_artifacts_with_source_paths():
    result = build_entity_warehouse([
        {
            "id": "gql-1",
            "role": "victim",
            "method": "POST",
            "url": "https://target.test/graphql",
            "json": {
                "operationName": "GetPortfolioHistory",
                "query": "query GetPortfolioHistory($userId: ID!, $walletId: ID!) { portfolio(userId: $userId, walletId: $walletId) { id } }",
                "variables": {"userId": "user_victim_123", "walletId": "wallet_victim_456"},
            },
        }
    ])
    by_value = {e["value"]: e for e in result["entities"]}
    assert by_value["user_victim_123"]["type"] == "user_id"
    assert by_value["user_victim_123"]["metadata"]["graphql_variable"] is True
    assert by_value["wallet_victim_456"]["source_path"] == "graphql.variables.walletId"


def test_emails_are_not_safe_for_path_forcing_without_whitelist():
    result = build_entity_warehouse([
        {"id": "r1", "role": "victim", "url": "https://target.test/profile", "response_body": {"email": "victim@example.test"}}
    ])
    email = next(e for e in result["entities"] if e["type"] == "email")
    assert email["safe_to_force"] is False
    assert result["metrics"]["email_force_blocked_count"] == 1

    allowed = build_entity_warehouse([
        {"id": "r1", "role": "victim", "url": "https://target.test/profile", "response_body": {"email": "victim@example.test"}}
    ], email_force_whitelist=["victim@example.test"])
    email_allowed = next(e for e in allowed["entities"] if e["type"] == "email")
    assert email_allowed["safe_to_force"] is True


def test_shared_entities_group_when_seen_by_attacker_and_victim():
    result = build_entity_warehouse([
        {"id": "a", "role": "attacker", "url": "https://target.test/api/account/acct_shared_1"},
        {"id": "v", "role": "victim", "url": "https://target.test/api/account/acct_shared_1"},
    ])
    shared_values = {e["value"] for e in result["groups"]["shared_entities"]}
    assert "acct_shared_1" in shared_values


def test_step8_extracts_victim_wallet_owner_alias_tenant_and_invoice_entities():
    result = build_entity_warehouse([
        {
            "id": "victim-response-1",
            "owner": "victim",
            "method": "GET",
            "url": "https://target.test/api/tenant/tenant_alpha/wallet/wallet_123",
            "response_body": {
                "user_id": "user_victim_123",
                "wallet_id": "wallet_123",
                "account_id": "acct_12345",
                "order_id": "order_88888",
                "transaction_id": "txn_99999",
                "invoice_id": "invoice_77777",
                "kyc_id": "kyc_abc123",
                "session_id": "session_secret_123",
                "tenant_id": "tenant_alpha",
            },
        }
    ])
    wallet = next(e for e in result["entities"] if e["value"] == "wallet_123")
    assert wallet["type"] == "wallet_id"
    assert wallet["owner"] == "victim"
    assert wallet["owner_role"] == "victim"
    assert wallet["safe_to_force"] is True
    assert "tenant_alpha" in wallet["tenant_markers"]
    assert any(e["type"] == "invoice_id" and e["value"] == "invoice_77777" for e in result["entities"])
    session = next(e for e in result["entities"] if e["type"] == "session_id")
    assert session["safe_to_force"] is False


def test_step8_graphql_variables_include_requested_entity_types():
    result = build_entity_warehouse([
        {
            "id": "gql-step8",
            "role": "victim",
            "url": "https://target.test/graphql",
            "json": {
                "query": "query($tenantId: ID!, $invoiceId: ID!) { invoice(tenantId: $tenantId, invoiceId: $invoiceId) { id } }",
                "variables": {"tenantId": "tenant_abc", "invoiceId": "invoice_123"},
            },
        }
    ])
    by_value = {e["value"]: e for e in result["entities"]}
    assert by_value["tenant_abc"]["type"] == "tenant_id"
    assert by_value["invoice_123"]["type"] == "invoice_id"
    assert by_value["invoice_123"]["safe_to_force"] is True
