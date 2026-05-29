from __future__ import annotations

from alisx.corpus.request_canonicalizer import canonicalize_corpus, canonicalize_request


def test_canonicalizer_normalizes_dedupes_and_builds_family():
    req = {
        "id": "r1",
        "method": "GET",
        "url": "https://Example.com/api/wallet/123?ts=1&b=2&a=1",
        "headers": {"Authorization": "Bearer secret", "X-Request-Id": "abc", "Accept": "application/json"},
        "role": "victim",
    }
    result = canonicalize_corpus([req, dict(req, id="r2")])

    assert result.metrics["canonical_request_count"] == 1
    assert result.duplicates_removed == 1
    row = result.requests[0]
    assert row.host == "example.com"
    assert row.query == {"a": ["1"], "b": ["2"]}
    assert row.headers["authorization"] == "<redacted>"
    assert "x-request-id" not in row.headers
    assert row.family_key.startswith("GET:example.com:/api/wallet/{id}")
    assert row.replay_envelope()["fingerprint"].startswith("req_")


def test_graphql_canonicalizer_creates_executable_replay_envelope():
    row = canonicalize_request({
        "method": "POST",
        "url": "https://example.com/graphql",
        "body": {"operationName": "GetWallet", "query": "query GetWallet($walletId: ID!){ wallet(id:$walletId){id}}", "variables": {"walletId": "wallet_1"}},
    })

    envelope = row.replay_envelope()
    assert row.replay_mode == "graphql-aware"
    assert envelope["graphql"]["operationName"] == "GetWallet"
    assert envelope["headers"]["apollo-require-preflight"] == "true"
