from __future__ import annotations

"""Authorization verifier engine for ALISX.

The engine plans and executes authorization probes through UnifiedExecutor and
passes evidence/signals to DecisionEngine.  It never performs direct network
work and it is not an independent final-decision authority.
"""

import copy
import json
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Iterable

from alisx.core.decision_contract import (
    EvidenceRef,
    FinalStatus,
    FindingCandidate,
    VerificationAttempt,
    VerificationDecision,
    stable_id,
)
from alisx.core.evidence_store import EvidenceStore
from alisx.decisions.decision_engine import DecisionEngine
from alisx.executor.unified_executor import ExecutionMode, ExecutorStatus, UnifiedExecutor
from alisx.registry.safety_rules import SafetyClassification, classify_request
from alisx.knowledge.security_knowledge_graph import get_security_knowledge_graph
from alisx.verification.depth_evaluator import enrich_decision_signals

IDENTIFIER_TYPES = {
    "object_id",
    "uuid",
    "numeric_id",
    "user_id",
    "account_id",
    "profile_id",
    "wallet_id",
    "kyc_id",
    "order_id",
    "transaction_id",
    "affiliate_id",
    "tenant_id",
    "org_id",
    "workspace_id",
    "team_id",
    "company_id",
    "project_id",
}
BLOCKED_FORCE_TYPES = {"email", "session_id", "api_key_id"}
READ_METHODS = {"GET", "HEAD", "OPTIONS"}
AUTHZ_FAMILIES = {"authorization", "workflow", "identity", "admin", "graphql"}


class AuthorizationProbeType(str, Enum):
    BOLA = "BOLA"
    BFLA = "BFLA"
    ROLE_BYPASS = "ROLE_BYPASS"
    TENANT_BYPASS = "TENANT_BYPASS"
    OWNERSHIP_BYPASS = "OWNERSHIP_BYPASS"
    ADMIN_CAPABILITY_LEAK = "ADMIN_CAPABILITY_LEAK"
    EXCESSIVE_PROPERTY_EXPOSURE = "EXCESSIVE_PROPERTY_EXPOSURE"
    MASS_ASSIGNMENT_HINT = "MASS_ASSIGNMENT_HINT"


@dataclass(frozen=True)
class AuthorizationProbe:
    probe_id: str
    probe_type: AuthorizationProbeType
    candidate: FindingCandidate
    request: dict[str, Any]
    expected_policy: str = "deny_or_sanitize"
    victim_entity: dict[str, Any] | None = None
    attacker_entity: dict[str, Any] | None = None
    capability: str | None = None
    source_request_id: str | None = None
    safety_classification: str = SafetyClassification.SAFE_READ.value
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "probe_id": self.probe_id,
            "probe_type": self.probe_type.value,
            "candidate": self.candidate.to_dict(),
            "request": copy.deepcopy(self.request),
            "expected_policy": self.expected_policy,
            "victim_entity": copy.deepcopy(self.victim_entity),
            "attacker_entity": copy.deepcopy(self.attacker_entity),
            "capability": self.capability,
            "source_request_id": self.source_request_id,
            "safety_classification": self.safety_classification,
            "metadata": dict(self.metadata),
        }


@dataclass(frozen=True)
class AuthorizationRunResult:
    probes: list[AuthorizationProbe]
    attempts: list[VerificationAttempt]
    decisions: list[VerificationDecision]
    metrics: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "probes": [p.to_dict() for p in self.probes],
            "attempts": [a.to_dict() for a in self.attempts],
            "decisions": [d.to_dict() for d in self.decisions],
            "metrics": dict(self.metrics),
        }


class AuthorizationEngine:
    """Plans BOLA/BFLA-style authorization probes and routes execution safely."""

    def __init__(
        self,
        *,
        executor: UnifiedExecutor | None = None,
        decision_engine: DecisionEngine | None = None,
        evidence_store: EvidenceStore | None = None,
        email_force_whitelist: Iterable[str] | None = None,
    ) -> None:
        self.executor = executor or UnifiedExecutor()
        self.decision_engine = decision_engine or DecisionEngine()
        self.evidence_store = evidence_store
        self.email_force_whitelist = {x.lower() for x in email_force_whitelist or []}
        self.knowledge_graph = get_security_knowledge_graph()

    def plan(
        self,
        *,
        requests: Iterable[dict[str, Any]] | None = None,
        entity_warehouse: Iterable[dict[str, Any]] | dict[str, Any] | None = None,
        state_capability_graph: dict[str, Any] | None = None,
        surface_map: Iterable[dict[str, Any]] | None = None,
    ) -> list[AuthorizationProbe]:
        reqs = [dict(r) for r in requests or [] if isinstance(r, dict)]
        entities = _entities(entity_warehouse)
        surface = [dict(s) for s in surface_map or [] if isinstance(s, dict)]
        graph = state_capability_graph or {}
        probes: list[AuthorizationProbe] = []
        probes.extend(self._plan_bola(reqs, entities))
        probes.extend(self._plan_bfla(reqs, graph, surface))
        probes.extend(self._plan_bopla_and_mass_assignment(reqs, surface))
        return _dedupe_probes(probes)

    def run(
        self,
        *,
        requests: Iterable[dict[str, Any]] | None = None,
        entity_warehouse: Iterable[dict[str, Any]] | dict[str, Any] | None = None,
        state_capability_graph: dict[str, Any] | None = None,
        surface_map: Iterable[dict[str, Any]] | None = None,
    ) -> AuthorizationRunResult:
        probes = self.plan(
            requests=requests,
            entity_warehouse=entity_warehouse,
            state_capability_graph=state_capability_graph,
            surface_map=surface_map,
        )
        attempts: list[VerificationAttempt] = []
        decisions: list[VerificationDecision] = []
        for probe in probes:
            attempt = self.verify_probe(probe)
            attempts.append(attempt)
            decisions.append(self.decision_engine.decide(
                probe.candidate,
                [attempt],
                observation=attempt.details.get("observation", {}),
                expected_policy=probe.expected_policy,
                impact=probe.candidate.impact,
            ))
        return AuthorizationRunResult(
            probes=probes,
            attempts=attempts,
            decisions=decisions,
            metrics={
                "engine": "alisx.engines.authorization.engine.AuthorizationEngine",
                "probe_count": len(probes),
                "attempt_count": len(attempts),
                "decision_count": len(decisions),
                "final_authority": "DecisionEngine",
                "direct_execution_allowed": False,
            },
        )

    def verify_probe(self, probe: AuthorizationProbe) -> VerificationAttempt:
        execution = self.executor.execute(
            {"candidate_id": probe.candidate.candidate_id, "request": probe.request, "engine": "authorization.engine"},
            engine="authorization.engine",
            mode=_mode_for_request(probe.request),
        )
        evidence_refs = self._evidence_refs(probe, execution)
        observation = _observation_from_execution(probe, execution)
        status = execution.final_status_hint
        executed = bool(execution.status == ExecutorStatus.EXECUTED and execution.executed_check)
        reproducibility = "repeatable" if observation.get("repeatability", 0) >= 2 else (
            "replay_stable" if executed else "REPLAY_WEAK"
        )
        return VerificationAttempt(
            attempt_id=f"authz_{probe.probe_id}",
            engine="alisx.engines.authorization.engine.AuthorizationEngine",
            executed_check=executed,
            status=status,
            evidence_refs=evidence_refs,
            reproducibility=reproducibility,
            safety_classification=probe.safety_classification,
            details={
                "probe": probe.to_dict(),
                "execution": execution.to_dict(),
                "observation": observation,
                "decision_authority": "DecisionEngine",
                "engine_can_confirm": False,
            },
        )

    def _plan_bola(self, requests: list[dict[str, Any]], entities: list[dict[str, Any]]) -> list[AuthorizationProbe]:
        attacker_entities = [e for e in entities if e.get("owner_role") == "attacker" and _force_allowed(e, self.email_force_whitelist)]
        victim_entities = [e for e in entities if e.get("owner_role") == "victim" and _force_allowed(e, self.email_force_whitelist)]
        req_by_source = _requests_by_source(requests)
        probes: list[AuthorizationProbe] = []
        for victim in victim_entities:
            for attacker in attacker_entities:
                if not _compatible_entity_types(attacker, victim):
                    continue
                template = req_by_source.get(str(attacker.get("source_request") or "")) or _find_template_request(requests, attacker)
                if not template:
                    continue
                if not _read_only_or_preboundary(template):
                    continue
                mutated = _replace_entity(template, str(attacker.get("value")), str(victim.get("value")))
                if mutated == template:
                    continue
                if _is_email_path_forcing(attacker, victim, template, mutated, self.email_force_whitelist):
                    continue
                probe_type = AuthorizationProbeType.TENANT_BYPASS if victim.get("type") in {"tenant_id", "org_id", "workspace_id", "team_id", "company_id", "project_id"} else AuthorizationProbeType.BOLA
                candidate = FindingCandidate(
                    candidate_id=stable_id({"type": probe_type.value, "request": template.get("id") or template.get("url"), "from": attacker.get("value"), "to": victim.get("value")}, prefix="authz"),
                    title=f"{probe_type.value} forced-owner authorization probe",
                    source="authorization_engine.bola_planner",
                    target={"url": mutated.get("url") or mutated.get("endpoint"), "method": mutated.get("method", "GET"), "role": "attacker"},
                    hypothesis="Attacker replay with victim-owned object id must be denied or sanitized.",
                    impact=_impact_for_entity(victim),
                    safety_classification=classify_request(mutated.get("method", "GET"), mutated.get("url") or mutated.get("endpoint") or "", mutated.get("body") or mutated.get("json")).value,
                    metadata={**self.knowledge_graph.get(_knowledge_key_for_probe_type(probe_type)).planning_context(), "probe_type": probe_type.value, "victim_entity_type": victim.get("type"), "attacker_entity_type": attacker.get("type")},
                )
                enriched_request = self.knowledge_graph.enrich_probe_plan(mutated, probe_type.value)
                probes.append(AuthorizationProbe(
                    probe_id=stable_id(candidate.to_dict(), prefix="probe"),
                    probe_type=probe_type,
                    candidate=candidate,
                    request=enriched_request,
                    victim_entity=victim,
                    attacker_entity=attacker,
                    source_request_id=str(template.get("id") or template.get("request_id") or ""),
                    safety_classification=candidate.safety_classification,
                ))
        return probes

    def _plan_bfla(self, requests: list[dict[str, Any]], graph: dict[str, Any], surface: list[dict[str, Any]]) -> list[AuthorizationProbe]:
        capabilities = _capabilities(graph)
        attacker_caps = set(_role_capabilities(graph, "attacker"))
        probes: list[AuthorizationProbe] = []
        for cap in capabilities:
            label = str(cap.get("label") or cap.get("capability_id") or "")
            roles = {str(r) for r in cap.get("roles") or []}
            if not label or "attacker" in roles or label in attacker_caps:
                continue
            if not roles.intersection({"victim", "admin", "owner", "high_state", "verified"}):
                continue
            for endpoint in cap.get("endpoints") or []:
                template = _request_for_endpoint(requests, str(endpoint)) or _surface_to_request(surface, str(endpoint))
                if not template or not _read_only_or_preboundary(template):
                    continue
                if not _authz_relevant_capability(label, template):
                    continue
                req = copy.deepcopy(template)
                req["role"] = "attacker"
                probe_type = AuthorizationProbeType.ADMIN_CAPABILITY_LEAK if "admin" in label or "export" in label else AuthorizationProbeType.BFLA
                candidate = FindingCandidate(
                    candidate_id=stable_id({"type": probe_type.value, "endpoint": endpoint, "capability": label}, prefix="authz"),
                    title=f"{probe_type.value} capability authorization probe",
                    source="authorization_engine.bfla_planner",
                    target={"url": req.get("url") or req.get("endpoint"), "method": req.get("method", "GET"), "role": "attacker", "capability": label},
                    hypothesis="Attacker lacking observed capability must be denied or sanitized on the same read-only/pre-boundary endpoint.",
                    impact=_impact_for_capability(label),
                    safety_classification=classify_request(req.get("method", "GET"), req.get("url") or req.get("endpoint") or "", req.get("body") or req.get("json")).value,
                    metadata={**self.knowledge_graph.get("BFLA").planning_context(), "probe_type": probe_type.value, "capability": label, "source_roles": sorted(roles)},
                )
                enriched_req = self.knowledge_graph.enrich_probe_plan(req, "BFLA")
                probes.append(AuthorizationProbe(
                    probe_id=stable_id(candidate.to_dict(), prefix="probe"),
                    probe_type=probe_type,
                    candidate=candidate,
                    request=enriched_req,
                    capability=label,
                    source_request_id=str(template.get("id") or template.get("request_id") or endpoint),
                    safety_classification=candidate.safety_classification,
                ))
        return probes


    def _plan_bopla_and_mass_assignment(self, requests: list[dict[str, Any]], surface: list[dict[str, Any]]) -> list[AuthorizationProbe]:
        """Plan read-only authorization-adjacent probes from captured facts.

        These probes are intentionally conservative: BOPLA/excessive property
        exposure may use read-only captured responses, while mass-assignment is
        emitted as a hint only and kept behind SafetyGate/explicit authorized
        active execution.  The engine still cannot confirm either class; it only
        returns decision signals.
        """
        probes: list[AuthorizationProbe] = []
        combined = list(requests) + [_surface_to_request(surface, str(item.get("url") or item.get("path") or "")) or {} for item in surface if isinstance(item, dict)]
        for req in [r for r in combined if isinstance(r, dict) and r]:
            url = str(req.get("url") or req.get("endpoint") or req.get("path") or "")
            method = str(req.get("method") or "GET").upper()
            body = req.get("json") or req.get("body") or {}
            response_body = str(req.get("response_body") or req.get("body_text") or "")
            if _read_only_or_preboundary(req) and _has_excessive_property_signal(response_body):
                candidate = FindingCandidate(
                    candidate_id=stable_id({"type": "EXCESSIVE_PROPERTY_EXPOSURE", "url": url, "method": method}, prefix="authz"),
                    title="BOPLA/excessive property exposure authorization probe",
                    source="authorization_engine.bopla_planner",
                    target={"url": url, "method": method, "role": req.get("role") or "attacker"},
                    hypothesis="Read-only response appears to expose object properties that require owner/private marker verification.",
                    impact="Potential excessive object property exposure across authorization boundary.",
                    safety_classification=classify_request(method, url, body).value,
                    metadata={**self.knowledge_graph.get("BOLA").planning_context(), "probe_type": AuthorizationProbeType.EXCESSIVE_PROPERTY_EXPOSURE.value, "bopla": True},
                )
                probes.append(AuthorizationProbe(
                    probe_id=stable_id(candidate.to_dict(), prefix="probe"),
                    probe_type=AuthorizationProbeType.EXCESSIVE_PROPERTY_EXPOSURE,
                    candidate=candidate,
                    request=self.knowledge_graph.enrich_probe_plan(copy.deepcopy(req), "BOLA"),
                    source_request_id=str(req.get("id") or req.get("request_id") or url),
                    safety_classification=candidate.safety_classification,
                    metadata={"readonly_bopla_hint": True},
                ))
            if method in {"POST", "PUT", "PATCH"} and _has_mass_assignment_signal(body):
                candidate = FindingCandidate(
                    candidate_id=stable_id({"type": "MASS_ASSIGNMENT_HINT", "url": url, "method": method}, prefix="authz"),
                    title="Mass-assignment authorization hint",
                    source="authorization_engine.mass_assignment_planner",
                    target={"url": url, "method": method, "role": req.get("role") or "attacker"},
                    hypothesis="Request body contains privileged client-controlled fields; execution requires explicit authorized active mode.",
                    impact="Potential privileged field over-posting if persisted by server.",
                    safety_classification=classify_request(method, url, body).value,
                    metadata={**self.knowledge_graph.get("MASS_ASSIGNMENT").planning_context(), "probe_type": AuthorizationProbeType.MASS_ASSIGNMENT_HINT.value},
                )
                probes.append(AuthorizationProbe(
                    probe_id=stable_id(candidate.to_dict(), prefix="probe"),
                    probe_type=AuthorizationProbeType.MASS_ASSIGNMENT_HINT,
                    candidate=candidate,
                    request=self.knowledge_graph.enrich_probe_plan(copy.deepcopy(req), "MASS_ASSIGNMENT"),
                    source_request_id=str(req.get("id") or req.get("request_id") or url),
                    safety_classification=candidate.safety_classification,
                    metadata={"mutation_hint_only": True},
                ))
        return probes

    def _evidence_refs(self, probe: AuthorizationProbe, execution: Any) -> list[EvidenceRef]:
        if execution.status != ExecutorStatus.EXECUTED or self.evidence_store is None:
            return []
        adapter = _adapter_result(execution)
        body = adapter.get("body") or adapter.get("response_body") or execution.output.get("body") or execution.output.get("response_body") or ""
        record = self.evidence_store.add_record(
            request_metadata={
                "method": probe.request.get("method", "GET"),
                "url": probe.request.get("url") or probe.request.get("endpoint"),
                "headers": probe.request.get("headers") or probe.request.get("request_headers") or {},
            },
            response_metadata={
                "status": adapter.get("status_code") or adapter.get("response_status") or execution.output.get("status_code"),
                "headers": adapter.get("headers") or adapter.get("response_headers") or {},
            },
            response_body=body,
            replay_attempt_ids=[f"authz_{probe.probe_id}"],
            role_information={"role": "attacker", "probe_type": probe.probe_type.value},
            owner_markers=[str(probe.victim_entity.get("value"))] if probe.victim_entity else [],
            private_markers=_private_markers_from_body(body),
            capability_markers=[probe.capability] if probe.capability else [],
            source="authorization_engine",
        )
        return [EvidenceRef(ref_id=record.evidence_id, kind="authorization_probe", path=str(self.evidence_store.public_dir / f"{record.evidence_id}.json"), hash=record.hashes.get("response_body_sha256"))]



def _knowledge_key_for_probe_type(probe_type: AuthorizationProbeType | str) -> str:
    value = probe_type.value if isinstance(probe_type, AuthorizationProbeType) else str(probe_type)
    return {
        "TENANT_BYPASS": "TENANT_ISOLATION",
        "OWNERSHIP_BYPASS": "BOLA",
        "ROLE_BYPASS": "BFLA",
        "ADMIN_CAPABILITY_LEAK": "BFLA",
        "EXCESSIVE_PROPERTY_EXPOSURE": "BOLA",
        "MASS_ASSIGNMENT_HINT": "MASS_ASSIGNMENT",
    }.get(value, value)

def _entities(entity_warehouse: Iterable[dict[str, Any]] | dict[str, Any] | None) -> list[dict[str, Any]]:
    if entity_warehouse is None:
        return []
    if isinstance(entity_warehouse, dict):
        if isinstance(entity_warehouse.get("entities"), list):
            return [dict(e) for e in entity_warehouse["entities"] if isinstance(e, dict)]
        groups = entity_warehouse.get("groups")
        if isinstance(groups, dict):
            out: list[dict[str, Any]] = []
            for values in groups.values():
                if isinstance(values, list):
                    out.extend(dict(e) for e in values if isinstance(e, dict))
            return out
        return []
    return [dict(e) for e in entity_warehouse if isinstance(e, dict)]


def _force_allowed(entity: dict[str, Any], email_force_whitelist: set[str]) -> bool:
    etype = str(entity.get("type") or "")
    value = str(entity.get("value") or "")
    if etype in BLOCKED_FORCE_TYPES:
        return etype == "email" and value.lower() in email_force_whitelist and bool(entity.get("safe_to_force"))
    return etype in IDENTIFIER_TYPES and bool(entity.get("safe_to_force", True))


def _compatible_entity_types(a: dict[str, Any], b: dict[str, Any]) -> bool:
    at, bt = str(a.get("type") or ""), str(b.get("type") or "")
    if at == bt:
        return True
    objectish = {"object_id", "numeric_id", "uuid"}
    return at in objectish and bt in objectish


def _requests_by_source(requests: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for req in requests:
        for key in ("id", "request_id", "source_artifact", "url", "endpoint"):
            if req.get(key):
                out[str(req[key])] = req
    return out


def _find_template_request(requests: list[dict[str, Any]], entity: dict[str, Any]) -> dict[str, Any] | None:
    value = str(entity.get("value") or "")
    for req in requests:
        if str(req.get("role") or "") != "attacker":
            continue
        if value and value in json.dumps(req, ensure_ascii=False, default=str):
            return req
    return None


def _read_only_or_preboundary(req: dict[str, Any]) -> bool:
    method = str(req.get("method") or "GET").upper()
    if method in READ_METHODS:
        return True
    if method == "POST" and _looks_graphql_query(req):
        return True
    return False


def _looks_graphql_query(req: dict[str, Any]) -> bool:
    payload = req.get("json") or req.get("body") or {}
    query = ""
    if isinstance(payload, dict):
        query = str(payload.get("query") or "")
    elif isinstance(payload, str):
        query = payload
    return "query" in query.lower() and "mutation" not in query.lower()


def _replace_entity(template: dict[str, Any], old: str, new: str) -> dict[str, Any]:
    mutated = copy.deepcopy(template)
    def repl(value: Any) -> Any:
        if isinstance(value, str):
            return value.replace(old, new)
        if isinstance(value, list):
            return [repl(v) for v in value]
        if isinstance(value, dict):
            return {k: repl(v) for k, v in value.items()}
        return value
    return repl(mutated)


def _is_email_path_forcing(attacker: dict[str, Any], victim: dict[str, Any], template: dict[str, Any], mutated: dict[str, Any], whitelist: set[str]) -> bool:
    if str(attacker.get("type")) != "email" and str(victim.get("type")) != "email":
        return False
    victim_value = str(victim.get("value") or "").lower()
    if victim_value in whitelist:
        return False
    url_before = str(template.get("url") or template.get("endpoint") or "")
    url_after = str(mutated.get("url") or mutated.get("endpoint") or "")
    return url_before != url_after


def _capabilities(graph: dict[str, Any]) -> list[dict[str, Any]]:
    caps = graph.get("capabilities") if isinstance(graph, dict) else None
    return [dict(c) for c in caps or [] if isinstance(c, dict)]


def _role_capabilities(graph: dict[str, Any], role: str) -> list[str]:
    identities = graph.get("identities") if isinstance(graph, dict) else []
    out: list[str] = []
    for ident in identities or []:
        if isinstance(ident, dict) and str(ident.get("role")) == role:
            out.extend(str(c) for c in ident.get("observed_capabilities") or [])
    return out


def _request_for_endpoint(requests: list[dict[str, Any]], endpoint: str) -> dict[str, Any] | None:
    for req in requests:
        if endpoint in {str(req.get("url") or ""), str(req.get("endpoint") or "")}:
            return req
    for req in requests:
        if endpoint and endpoint in str(req.get("url") or req.get("endpoint") or ""):
            return req
    return None


def _surface_to_request(surface: list[dict[str, Any]], endpoint: str) -> dict[str, Any] | None:
    for item in surface:
        url = str(item.get("url") or "")
        if endpoint and endpoint not in url:
            continue
        return {"method": item.get("method", "GET"), "url": url, "role": "attacker"}
    return None


def _authz_relevant_capability(label: str, template: dict[str, Any]) -> bool:
    haystack = f"{label} {template.get('url') or template.get('endpoint') or ''}".lower()
    return any(marker in haystack for marker in ("wallet", "admin", "user", "export", "kyc", "session", "affiliate", "settings", "graphql", "transaction", "account"))


def _impact_for_entity(entity: dict[str, Any]) -> str:
    sensitive = str(entity.get("sensitive_class") or "generic_object")
    etype = str(entity.get("type") or "object")
    if sensitive in {"financial_object", "account_object"} or etype in {"wallet_id", "transaction_id", "account_id"}:
        return "Potential unauthorized access to financial/account-owned object data."
    if sensitive == "identity_object" or etype == "kyc_id":
        return "Potential unauthorized access to identity/KYC-owned object data."
    if sensitive == "tenant_marker" or etype in {"tenant_id", "org_id"}:
        return "Potential tenant or organization boundary bypass."
    return "Potential unauthorized access to another user's owned object."


def _impact_for_capability(label: str) -> str:
    low = label.lower()
    if "admin" in low or "export" in low:
        return "Potential unauthorized admin capability or bulk-data exposure."
    if "wallet" in low or "transaction" in low or "withdraw" in low:
        return "Potential unauthorized financial capability exposure."
    if "kyc" in low:
        return "Potential unauthorized identity/KYC workflow capability exposure."
    return "Potential function-level authorization bypass."


def _mode_for_request(request: dict[str, Any]) -> ExecutionMode:
    url = str(request.get("url") or request.get("endpoint") or "").lower()
    body = request.get("json") or request.get("body") or {}
    if "graphql" in url or (isinstance(body, dict) and ("query" in body or "operationName" in body)):
        return ExecutionMode.GRAPHQL_REPLAY
    if url.startswith("ws://") or url.startswith("wss://") or request.get("websocket"):
        return ExecutionMode.WEBSOCKET_METADATA
    if request.get("browser_context") or request.get("cdp_target"):
        return ExecutionMode.BROWSER_NATIVE
    return ExecutionMode.RAW_HTTP


def _adapter_result(execution: Any) -> dict[str, Any]:
    output = getattr(execution, "output", {}) or {}
    adapter = output.get("adapter_result") if isinstance(output, dict) else None
    return dict(adapter) if isinstance(adapter, dict) else {}


def _observation_from_execution(probe: AuthorizationProbe, execution: Any) -> dict[str, Any]:
    adapter = _adapter_result(execution)
    output = getattr(execution, "output", {}) or {}
    status_code = adapter.get("status_code") or adapter.get("response_status") or output.get("status_code") or output.get("response_status")
    body = str(adapter.get("body") or adapter.get("response_body") or output.get("body") or output.get("response_body") or "")
    victim_marker = str((probe.victim_entity or {}).get("value") or "")
    attacker_marker = str((probe.attacker_entity or {}).get("value") or "")
    private_markers = _private_markers_from_body(body)
    capability_accepted = bool(probe.capability and _status_2xx(status_code) and not _looks_sanitized(body))
    owner_marker_observed = bool(victim_marker and victim_marker in body)
    public_object = _looks_public_object(body, probe.request)
    own_object_only = bool(attacker_marker and attacker_marker in body and not owner_marker_observed)
    # Authorization confirmation requires a boundary marker.  Generic private
    # field words such as "balance" are not enough without an owner/capability
    # marker; otherwise BOPLA hints can become noisy confirmations.
    unauthorized_private = bool(_status_2xx(status_code) and private_markers and owner_marker_observed and not own_object_only and not public_object)
    observation = {
        "status_code": status_code,
        "body": body,
        "empty_response": _status_2xx(status_code) and not body.strip(),
        "sanitized_response": _looks_sanitized(body),
        "own_object_only": own_object_only,
        "owner_marker_observed": owner_marker_observed,
        "private_marker_observed": unauthorized_private,
        "capability_marker_observed": capability_accepted,
        "actual_unauthorized_access": bool(_status_2xx(status_code) and not public_object and (owner_marker_observed or unauthorized_private or capability_accepted)),
        "capability_bypass": capability_accepted and not public_object,
        "foreign_owner_marker_visible": owner_marker_observed and not public_object,
        "public_object": public_object,
        "object_visibility_public": public_object,
        "missing_owner_marker": not owner_marker_observed and not capability_accepted,
        "repeatability": int(output.get("repeatability") or adapter.get("repeatability") or 2 if _status_2xx(status_code) else 1),
        "expected_deny": True,
        "redirect_only": _is_redirect(status_code),
        "location": adapter.get("location") or output.get("location"),
    }
    enriched = enrich_decision_signals(
        observation,
        probe_type=probe.probe_type.value,
        request=probe.request,
        execution=execution,
        victim_marker=victim_marker,
        attacker_marker=attacker_marker,
        capability=probe.capability,
        expected_policy=probe.expected_policy,
    )
    return _authorization_marker_guard(enriched, probe=probe)


def _private_markers_from_body(body: Any) -> list[str]:
    text = str(body or "")
    markers: list[str] = []
    for marker in ("email", "phone", "address", "balance", "wallet", "kyc", "apiKey", "secret", "transaction"):
        if re.search(rf"\b{re.escape(marker)}\b", text, re.I):
            markers.append(marker)
    return markers


def _status_2xx(value: Any) -> bool:
    try:
        code = int(value)
    except Exception:
        return False
    return 200 <= code < 300


def _is_redirect(value: Any) -> bool:
    try:
        code = int(value)
    except Exception:
        return False
    return 300 <= code < 400


def _looks_sanitized(body: str) -> bool:
    low = str(body or "").lower().strip()
    return low in {"{}", "[]", "null"} or "redacted" in low or "sanitized" in low


def _dedupe_probes(probes: list[AuthorizationProbe]) -> list[AuthorizationProbe]:
    out: list[AuthorizationProbe] = []
    seen: set[str] = set()
    for probe in probes:
        key = probe.probe_id
        if key not in seen:
            seen.add(key)
            out.append(probe)
    return out


def _has_excessive_property_signal(body: Any) -> bool:
    text = str(body or "")
    if not text.strip():
        return False
    low = text.lower()
    return any(marker in low for marker in ("email", "phone", "address", "balance", "kyc", "ssn", "secret", "apikey", "transaction"))


def _has_mass_assignment_signal(body: Any) -> bool:
    if isinstance(body, str):
        try:
            body = json.loads(body)
        except Exception:
            low = body.lower()
            return any(marker in low for marker in ("role", "isadmin", "admin", "verified", "kyc", "owner", "tenantid", "permission"))
    if not isinstance(body, dict):
        return False
    keys = {str(k).lower().replace("_", "") for k in body.keys()}
    privileged = {"role", "isadmin", "admin", "verified", "kycstatus", "ownerid", "tenantid", "permissions", "scope", "capability"}
    return bool(keys.intersection(privileged))


def _looks_public_object(body: Any, request: dict[str, Any] | None = None) -> bool:
    req = request or {}
    if req.get("public_object") or req.get("object_visibility") == "public" or req.get("visibility") == "public":
        return True
    text = str(body or "").lower()
    if not text:
        return False
    return any(pattern in text for pattern in (
        '"public":true',
        '"visibility":"public"',
        '"is_public":true',
        '"shared":true',
        '"access":"public"',
    ))


def _authorization_marker_guard(obs: dict[str, Any], *, probe: AuthorizationProbe) -> dict[str, Any]:
    guarded = dict(obs)
    public_object = _truthy(guarded.get("public_object")) or _truthy(guarded.get("object_visibility_public"))
    owner_seen = _truthy(guarded.get("owner_marker_observed")) or _truthy(guarded.get("foreign_owner_marker_visible"))
    capability_seen = _truthy(guarded.get("capability_marker_observed"))
    if public_object:
        guarded["actual_unauthorized_access"] = False
        guarded["capability_bypass"] = False
        guarded["private_marker_observed"] = False
        guarded["false_confirm_guard"] = sorted(set(list(guarded.get("false_confirm_guard") or []) + ["public_object"]))
        return guarded
    # BOLA/IDOR/tenant checks require a foreign owner marker; generic private
    # words alone are BOPLA hints, not enough to confirm authorization bypass.
    if probe.probe_type in {AuthorizationProbeType.BOLA, AuthorizationProbeType.TENANT_BYPASS, AuthorizationProbeType.OWNERSHIP_BYPASS, AuthorizationProbeType.EXCESSIVE_PROPERTY_EXPOSURE}:
        if not owner_seen:
            guarded["private_marker_observed"] = False
            guarded["actual_unauthorized_access"] = False
            guarded["foreign_owner_marker_visible"] = False
            guarded["owner_marker_observed"] = False
            guarded["missing_owner_marker"] = True
            guarded["false_confirm_guard"] = sorted(set(list(guarded.get("false_confirm_guard") or []) + ["missing_owner_or_capability_marker"]))
    if probe.probe_type in {AuthorizationProbeType.BFLA, AuthorizationProbeType.ROLE_BYPASS, AuthorizationProbeType.ADMIN_CAPABILITY_LEAK}:
        if not capability_seen:
            guarded["capability_bypass"] = False
            guarded["actual_unauthorized_access"] = False
            guarded["missing_owner_marker"] = True
    return guarded


def _truthy(value: Any) -> bool:
    if isinstance(value, str):
        return value.strip().lower() in {"1", "true", "yes", "y", "on", "observed", "present"}
    return bool(value)
