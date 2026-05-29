from __future__ import annotations

from alisx.learning.strategy_memory import StrategyMemory, apply_strategy_memory_to_probe, apply_strategy_memory_to_replay


def test_seed_strategy_suggests_apollo_replay_headers(tmp_path):
    memory = StrategyMemory.load(tmp_path / "strategy_memory.json")

    advice = memory.suggest_for_replay({"url": "https://app.test/graphql", "operationName": "GetWallet", "headers": {}})

    assert "graphql_apollo_preflight" in advice.matched_strategy_ids
    assert {s["name"] for s in advice.suggestions if s.get("kind") == "header"} >= {"apollo-require-preflight", "content-type"}


def test_apply_strategy_memory_to_replay_adds_safe_headers(tmp_path):
    path = tmp_path / "strategy_memory.json"
    StrategyMemory.load(path).save()

    replay = apply_strategy_memory_to_replay({"url": "/graphql", "headers": {}}, path=path)

    assert replay["headers"]["apollo-require-preflight"] == "true"
    assert replay["headers"]["content-type"] == "application/json"
    assert replay["strategy_memory"]["matched_strategy_ids"]


def test_nextjs_source_map_strategy_proposes_probe_path(tmp_path):
    memory = StrategyMemory.load(tmp_path / "strategy_memory.json")

    advice = memory.suggest_for_probe({"path": "/_next/static/chunks/app.js", "bug_type": "source maps"})

    assert "nextjs_source_maps" in advice.matched_strategy_ids
    assert any(s.get("kind") == "candidate_path" and "/_next/static" in s.get("path", "") for s in advice.suggestions)


def test_wallet_owner_marker_strategy_enriches_probe(tmp_path):
    path = tmp_path / "strategy_memory.json"
    StrategyMemory.load(path).save()
    probe = {"probe_type": "forced_owner", "baseline_request": {"path": "/api/wallet/wallet_123"}, "mutation": {}}

    enriched = apply_strategy_memory_to_probe(probe, path=path)

    advice = enriched["metadata"]["strategy_memory"]
    assert "wallet_owner_markers" in advice["matched_strategy_ids"]
    assert any(s.get("kind") == "owner_marker_field" and "accountId" in s.get("fields", []) for s in advice["suggestions"])


def test_custom_strategy_is_persisted_and_reused(tmp_path):
    path = tmp_path / "strategy_memory.json"
    memory = StrategyMemory.load(path)
    memory.remember_strategy(
        name="Custom replay hint",
        triggers=["x-custom-replay-error"],
        applies_to=["replay"],
        improvements=[{"kind": "header", "name": "x-custom-replay", "value": "1"}],
    )
    memory.save()

    reloaded = StrategyMemory.load(path)
    replay = reloaded.apply_to_replay({"url": "/api", "headers": {}, "error": "x-custom-replay-error"})

    assert replay["headers"]["x-custom-replay"] == "1"
