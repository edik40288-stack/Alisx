from __future__ import annotations

import json

from alisx.knowledge.security_knowledge_graph import (
    REQUIRED_RULE_FIELDS,
    SecurityKnowledgeGraph,
    get_security_knowledge_graph,
)
from alisx.engines.planner import MissionPlanner
from alisx.core.models import EndpointCapability, MethodClass
from alisx.core.state import HunterState


def test_bola_has_complete_planning_rules() -> None:
    graph = get_security_knowledge_graph()
    bola = graph.get("BOLA")

    assert bola.signals
    assert bola.verification_strategy
    assert bola.false_positive_signals
    assert bola.confirmed_requires
    assert bola.evidence_requirements
    assert "repeatable response" in bola.confirmed_requires


def test_each_bug_class_has_signal_verification_refutation_and_evidence_rules() -> None:
    graph = get_security_knowledge_graph()
    graph.validate_complete()

    for pattern in graph.all_patterns():
        raw = pattern.to_dict()
        for field_name in REQUIRED_RULE_FIELDS:
            assert raw[field_name], f"{pattern.bug_type} missing {field_name}"


def test_alias_lookup_and_probe_plan_enrichment() -> None:
    graph = get_security_knowledge_graph()
    assert graph.get("IDOR").bug_type == "BOLA"

    enriched = graph.enrich_probe_plan({"method": "GET", "url": "/api/users/1"}, "bola_idor")
    assert enriched["bug_type"] == "BOLA"
    assert enriched["knowledge"]["verification_strategy"]
    assert enriched["markers"]["evidence_requirements"]
    assert enriched["markers"]["false_positive_signals"]


def test_data_file_is_validated_by_graph_loader() -> None:
    graph = SecurityKnowledgeGraph()
    with graph.pattern_path.open("r", encoding="utf-8") as fh:
        payload = json.load(fh)
    assert payload["bug_patterns"]
    assert payload["source"] == "data/knowledge/classes"
    manifest_types = {bug_type for entry in payload["bug_patterns"] for bug_type in entry["bug_types"]}
    assert manifest_types >= {"BOLA", "BFLA"}


def test_mission_planner_uses_security_knowledge_graph_for_probe_plans() -> None:
    state = HunterState()
    state.endpoints["GET /api/accounts/{id}"] = EndpointCapability(
        endpoint="/api/accounts/{id}",
        method="GET",
        method_class=MethodClass.READ,
        accepts=["account_id"],
        returns=["account_id"],
        sensitive_fields=["email"],
        impact_score=40,
        seen_roles=["attacker", "victim"],
    )

    missions = MissionPlanner(state).build()
    bola = next(m for m in missions if m.category == "bola_idor")
    assert bola.knowledge["knowledge_bug_type"] == "BOLA"
    assert bola.knowledge["verification_strategy"]
    assert bola.knowledge["refutation_strategy"]
    assert bola.knowledge["evidence_requirements"]
