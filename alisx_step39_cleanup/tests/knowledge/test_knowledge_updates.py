from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from alisx.knowledge.security_knowledge_graph import SecurityKnowledgeGraph
from alisx.knowledge.updater import KnowledgeUpdater


ROOT = Path(__file__).resolve().parents[2]
SOURCE_KNOWLEDGE = ROOT / "data" / "knowledge"


def _copy_knowledge(tmp_path: Path) -> Path:
    dst = tmp_path / "knowledge"
    shutil.copytree(SOURCE_KNOWLEDGE, dst)
    return dst


def test_new_pattern_can_be_added_without_engine_code_changes(tmp_path: Path) -> None:
    knowledge_dir = _copy_knowledge(tmp_path)
    updater = KnowledgeUpdater(knowledge_dir=knowledge_dir)

    result = updater.add_pattern(
        {
            "bug_type": "CACHE_AUTHZ_LEAK",
            "category": "cache",
            "signal": ["authenticated cacheable API", "private marker in cacheable response"],
            "probe": ["replay safe read as victim", "replay same URL as anonymous or attacker"],
            "evidence_rule": ["private marker visible across identity boundary", "cache headers captured"],
            "false_positive_rule": ["public cacheable endpoint", "shared non-sensitive response"],
            "blocked_actions": ["cache purge or destructive mutation without explicit authorization"],
            "safe_methods": ["GET"],
        }
    )

    assert result.added is True
    assert result.graph_validated is True
    graph = SecurityKnowledgeGraph(pattern_path=knowledge_dir / "bug_patterns.json")
    pattern = graph.get("CACHE_AUTHZ_LEAK")
    assert "authenticated cacheable API" in pattern.signals
    enriched = graph.enrich_probe_plan({"probe_type": "CACHE_AUTHZ_LEAK"})
    assert enriched["knowledge"]["evidence_requirements"]
    assert enriched["knowledge"]["false_positive_rules"]


def test_update_requires_structured_signal_probe_evidence_and_false_positive_rule(tmp_path: Path) -> None:
    knowledge_dir = _copy_knowledge(tmp_path)
    updater = KnowledgeUpdater(knowledge_dir=knowledge_dir)

    with pytest.raises(ValueError, match="signal, probe, evidence_rule, false_positive_rule"):
        updater.add_pattern({"bug_type": "TEXT_ONLY", "description": "look for weird behavior"})


def test_false_positive_rule_can_be_added_with_pattern(tmp_path: Path) -> None:
    knowledge_dir = _copy_knowledge(tmp_path)
    updater = KnowledgeUpdater(knowledge_dir=knowledge_dir)

    result = updater.add_pattern(
        {
            "bug_type": "WEBSOCKET_AUTHZ",
            "category": "websocket",
            "signal": ["websocket endpoint", "identity-bearing subscription id"],
            "probe": ["open authorized safe subscription", "compare attacker/victim event markers"],
            "evidence_rule": ["victim event marker visible to attacker", "role comparison evidence"],
            "false_positive_rule": ["broadcast event", "public channel"],
            "false_positive_rules": [
                {
                    "rule_id": "websocket_broadcast_public_channel",
                    "title": "Broadcast event is not private leakage",
                    "bug_types": ["WEBSOCKET_AUTHZ"],
                    "signals_any": ["broadcast_event", "public_channel"],
                    "outcome": "REFUTED",
                    "reason": "broadcast/public channels are not authorization bypass evidence",
                }
            ],
        }
    )

    assert result.false_positive_rules_added == ("websocket_broadcast_public_channel",)
    fp_payload = json.loads((knowledge_dir / "false_positive_rules.json").read_text())
    assert any(rule["rule_id"] == "websocket_broadcast_public_channel" for rule in fp_payload["rules"])


def test_existing_pattern_requires_replace_to_modify(tmp_path: Path) -> None:
    knowledge_dir = _copy_knowledge(tmp_path)
    updater = KnowledgeUpdater(knowledge_dir=knowledge_dir)
    update = {
        "bug_type": "BOLA",
        "category": "authorization",
        "signal": ["object id in path"],
        "probe": ["forced owner replay"],
        "evidence_rule": ["attacker sees victim marker"],
        "false_positive_rule": ["public object"],
    }

    with pytest.raises(ValueError, match="already exists"):
        updater.add_pattern(update)

    result = updater.add_pattern(update | {"aliases": ["IDOR"]}, replace=True)
    assert result.updated is True
    graph = SecurityKnowledgeGraph(pattern_path=knowledge_dir / "bug_patterns.json")
    assert graph.get("BOLA").bug_type == "BOLA"
