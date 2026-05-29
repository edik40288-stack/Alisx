from __future__ import annotations

from alisx.knowledge.security_knowledge_graph import get_security_knowledge_graph


REQUIRED_BUG_CLASSES = {
    "BOLA",
    "BFLA",
    "TENANT_ISOLATION",
    "MASS_ASSIGNMENT",
    "GRAPHQL_AUTHZ",
    "WORKFLOW_BYPASS",
    "KYC_BYPASS",
    "RACE",
    "OAUTH_MISTAKES",
    "SESSION_CONFUSION",
    "CORS",
    "SOURCE_MAPS",
    "DEBUG_EXPOSURE",
    "CVE_KEV",
    "LLM_SECURITY",
    "CLIENT_SIDE_TRUST",
}


def test_required_bug_class_coverage_is_loaded_from_class_files() -> None:
    graph = get_security_knowledge_graph()
    loaded = {pattern.bug_type for pattern in graph.all_patterns()}

    assert REQUIRED_BUG_CLASSES <= loaded


def test_every_bug_class_has_probe_refutation_evidence_and_blocking_rules() -> None:
    graph = get_security_knowledge_graph()

    for pattern in graph.all_patterns():
        assert pattern.signals, f"{pattern.bug_type} missing signals"
        assert pattern.probe_strategy, f"{pattern.bug_type} missing probe_strategy"
        assert pattern.verification_strategy, f"{pattern.bug_type} missing verification_strategy"
        assert pattern.refutation_strategy, f"{pattern.bug_type} missing refutation_strategy"
        assert pattern.evidence_requirements, f"{pattern.bug_type} missing evidence_requirements"
        assert pattern.false_positive_rules, f"{pattern.bug_type} missing false_positive_rules"
        assert pattern.blocked_actions, f"{pattern.bug_type} missing blocked_actions"


def test_graph_can_answer_specific_strategy_questions() -> None:
    graph = get_security_knowledge_graph()

    graphql_bola = graph.get("GRAPHQL_BOLA")
    assert graphql_bola.bug_type == "GRAPHQL_AUTHZ"
    assert any("object" in step.lower() or "resolver" in step.lower() for step in graphql_bola.probe_strategy)

    cors = graph.get("CORS")
    assert any("credentials" in rule.lower() or "public" in rule.lower() for rule in cors.false_positive_rules)

    workflow = graph.get("WORKFLOW_BYPASS")
    assert any("after-state" in item.lower() or "state" in item.lower() for item in workflow.evidence_requirements)


def test_probe_plan_enrichment_exposes_new_coverage_fields() -> None:
    graph = get_security_knowledge_graph()
    enriched = graph.enrich_probe_plan({"method": "POST", "url": "/graphql"}, "GRAPHQL_BOLA")

    assert enriched["knowledge"]["probe_strategy"]
    assert enriched["knowledge"]["false_positive_rules"]
    assert enriched["knowledge"]["blocked_actions"]
    assert enriched["markers"]["blocked_actions"]
