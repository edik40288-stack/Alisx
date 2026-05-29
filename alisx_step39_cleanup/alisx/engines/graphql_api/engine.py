from __future__ import annotations

"""GraphQL/API verifier engine for ALISX.

The engine recovers executable GraphQL/REST artifacts, plans safe parameter and
variable tampering probes, and routes every probe through UnifiedExecutor.  It is
not a final decision authority: CONFIRMED/REFUTED remain DecisionEngine-only.
"""

import copy
import json
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Iterable
from urllib.parse import parse_qs, urlencode, urlsplit, urlunsplit

from alisx.core.decision_contract import (
    EvidenceRef,
    FinalStatus,
    FindingCandidate,
    VerificationAttempt,
    VerificationDecision,
    stable_id,
)
from alisx.core.evidence_store import EvidenceStore
from alisx.corpus.graphql_operation_store import GraphQLOperationArtifact, GraphQLOperationStore
from alisx.decisions.decision_engine import DecisionEngine
from alisx.executor.unified_executor import ExecutionMode, ExecutorStatus, UnifiedExecutor
from alisx.registry.safety_rules import SafetyClassification, classify_request
from alisx.core.env_policy import lab_max_power_enabled
from alisx.verification.depth_evaluator import enrich_decision_signals

ID_KEYS = {
    "id",
    "uuid",
    "userid",
    "user_id",
    "accountid",
    "account_id",
    "walletid",
    "wallet_id",
    "kycid",
    "kyc_id",
    "transactionid",
    "transaction_id",
    "profileid",
    "profile_id",
    "sessionid",
    "session_id",
    "affiliateid",
    "affiliate_id",
    "tenantid",
    "tenant_id",
    "orgid",
    "org_id",
    "workspaceid",
    "workspace_id",
    "teamid",
    "team_id",
    "companyid",
    "company_id",
    "projectid",
    "project_id",
}
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
GRAPHQL_HEADERS = {
    "content-type": "application/json",
    "apollo-require-preflight": "true",
}
PRIVATE_FIELD_RE = re.compile(r"\b(email|phone|ssn|dob|address|kyc|balance|wallet|api[_-]?key|secret|token)\b", re.I)
ADMIN_FIELD_RE = re.compile(r"\b(admin|role|permissions|exportUsers|approveKyc|mutation)\b", re.I)


class GraphQLAPIProbeType(str, Enum):
    GRAPHQL_BOLA_VARIABLE = "GRAPHQL_BOLA_VARIABLE"
    UNAUTHORIZED_RESOLVER_ACCESS = "UNAUTHORIZED_RESOLVER_ACCESS"
    EXCESSIVE_FIELDS = "EXCESSIVE_FIELDS"
    INTROSPECTION_EXPOSURE = "INTROSPECTION_EXPOSURE"
    ALIAS_BATCHING_ABUSE = "ALIAS_BATCHING_ABUSE"
    FRAGMENT_TRAVERSAL = "FRAGMENT_TRAVERSAL"
    REST_PARAMETER_TAMPERING = "REST_PARAMETER_TAMPERING"
    MASS_ASSIGNMENT_HINT = "MASS_ASSIGNMENT_HINT"
    VERB_METHOD_CONFUSION = "VERB_METHOD_CONFUSION"
    GRAPHQL_CSRF_PREFLIGHT_CONFUSION = "GRAPHQL_CSRF_PREFLIGHT_CONFUSION"
    MISSING_GRAPHQL_PAYLOAD = "MISSING_GRAPHQL_PAYLOAD"
    MUTATION_BLOCKED = "MUTATION_BLOCKED"


@dataclass(frozen=True)
class GraphQLAPIProbe:
    probe_id: str
    probe_type: GraphQLAPIProbeType
    candidate: FindingCandidate
    request: dict[str, Any]
    expected_policy: str = "deny_or_sanitize"
    operation: dict[str, Any] | None = None
    variable_path: str | None = None
    victim_entity: dict[str, Any] | None = None
    attacker_entity: dict[str, Any] | None = None
    safety_classification: str = SafetyClassification.SAFE_READ.value
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "probe_id": self.probe_id,
            "probe_type": self.probe_type.value,
            "candidate": self.candidate.to_dict(),
            "request": copy.deepcopy(self.request),
            "expected_policy": self.expected_policy,
            "operation": copy.deepcopy(self.operation),
            "variable_path": self.variable_path,
            "victim_entity": copy.deepcopy(self.victim_entity),
            "attacker_entity": copy.deepcopy(self.attacker_entity),
            "safety_classification": self.safety_classification,
            "metadata": dict(self.metadata),
        }


@dataclass(frozen=True)
class GraphQLAPIRunResult:
    probes: list[GraphQLAPIProbe]
    attempts: list[VerificationAttempt]
    decisions: list[VerificationDecision]
    metrics: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "probes": [probe.to_dict() for probe in self.probes],
            "attempts": [attempt.to_dict() for attempt in self.attempts],
            "decisions": [decision.to_dict() for decision in self.decisions],
            "metrics": dict(self.metrics),
        }


class GraphQLAPIEngine:
    """Plans and executes GraphQL/REST API probes through UnifiedExecutor."""

    def __init__(
        self,
        *,
        executor: UnifiedExecutor | None = None,
        decision_engine: DecisionEngine | None = None,
        evidence_store: EvidenceStore | None = None,
    ) -> None:
        self.executor = executor or UnifiedExecutor()
        self.decision_engine = decision_engine or DecisionEngine()
        self.evidence_store = evidence_store

    def plan(
        self,
        *,
        requests: Iterable[dict[str, Any]] | None = None,
        graphql_operations: Iterable[dict[str, Any] | GraphQLOperationArtifact] | None = None,
        entity_warehouse: Iterable[dict[str, Any]] | dict[str, Any] | None = None,
        surface_map: Iterable[dict[str, Any]] | None = None,
    ) -> list[GraphQLAPIProbe]:
        reqs = [dict(r) for r in requests or [] if isinstance(r, dict)]
        operations = _operation_dicts(graphql_operations)
        if not operations:
            store = GraphQLOperationStore()
            store.add_many_from_requests(reqs)
            operations = [op.to_dict() for op in store.all()]
        entities = _entities(entity_warehouse)
        surface = [dict(s) for s in surface_map or [] if isinstance(s, dict)]
        probes: list[GraphQLAPIProbe] = []
        probes.extend(self._plan_graphql_variable_bola(operations, entities, reqs))
        probes.extend(self._plan_graphql_operation_probes(operations))
        probes.extend(self._plan_rest_parameter_probes(reqs, entities))
        probes.extend(self._plan_rest_surface_hints(surface, reqs))
        return _dedupe_probes(probes)

    def run(
        self,
        *,
        requests: Iterable[dict[str, Any]] | None = None,
        graphql_operations: Iterable[dict[str, Any] | GraphQLOperationArtifact] | None = None,
        entity_warehouse: Iterable[dict[str, Any]] | dict[str, Any] | None = None,
        surface_map: Iterable[dict[str, Any]] | None = None,
    ) -> GraphQLAPIRunResult:
        probes = self.plan(
            requests=requests,
            graphql_operations=graphql_operations,
            entity_warehouse=entity_warehouse,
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
        return GraphQLAPIRunResult(
            probes=probes,
            attempts=attempts,
            decisions=decisions,
            metrics={
                "engine": "alisx.engines.graphql_api.engine.GraphQLAPIEngine",
                "probe_count": len(probes),
                "attempt_count": len(attempts),
                "decision_count": len(decisions),
                "final_authority": "DecisionEngine",
                "direct_execution_allowed": False,
            },
        )

    def verify_probe(self, probe: GraphQLAPIProbe) -> VerificationAttempt:
        preflight = _pre_execution_guard(probe)
        if preflight:
            status, reason, observation = preflight
            return VerificationAttempt(
                attempt_id=f"gqlapi_{probe.probe_id}",
                engine="alisx.engines.graphql_api.engine.GraphQLAPIEngine",
                executed_check=False,
                status=status,
                evidence_refs=[],
                reproducibility="not_checked",
                safety_classification=probe.safety_classification,
                details={
                    "probe": probe.to_dict(),
                    "execution": {"status": status.value, "reason": reason, "executed_check": False},
                    "observation": observation,
                    "decision_authority": "DecisionEngine",
                    "engine_can_confirm": False,
                    "pre_execution_guard": reason,
                },
            )

        execution = self.executor.execute(
            {"candidate_id": probe.candidate.candidate_id, "request": probe.request, "engine": "graphql_api.engine"},
            engine="graphql_api.engine",
            mode=_mode_for_probe(probe),
        )
        evidence_refs = self._evidence_refs(probe, execution)
        observation = _observation_from_probe_execution(probe, execution)
        executed = bool(execution.status == ExecutorStatus.EXECUTED and execution.executed_check)
        reproducibility = "repeatable" if observation.get("repeatability", 0) >= 2 else (
            "replay_stable" if executed and execution.replay and execution.replay.passed_quality_gate else "REPLAY_WEAK"
        )
        return VerificationAttempt(
            attempt_id=f"gqlapi_{probe.probe_id}",
            engine="alisx.engines.graphql_api.engine.GraphQLAPIEngine",
            executed_check=executed,
            status=execution.final_status_hint,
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

    def _plan_graphql_variable_bola(
        self,
        operations: list[dict[str, Any]],
        entities: list[dict[str, Any]],
        requests: list[dict[str, Any]],
    ) -> list[GraphQLAPIProbe]:
        max_power = lab_max_power_enabled()
        attacker_ops = [op for op in operations if str(op.get("role") or "").lower() == "attacker" and (max_power or op.get("safe_to_replay", True))]
        victim_entities = [e for e in entities if e.get("owner_role") == "victim" and _safe_entity_for_probe(e)]
        attacker_entities = [e for e in entities if e.get("owner_role") == "attacker" and _safe_entity_for_probe(e)]
        req_by_source = _requests_by_source(requests)
        probes: list[GraphQLAPIProbe] = []
        for op in attacker_ops:
            variables = dict(op.get("variables") or {})
            if not variables:
                continue
            for attacker_entity in attacker_entities:
                path = _find_variable_path_for_value(variables, str(attacker_entity.get("value")))
                if not path:
                    continue
                for victim_entity in victim_entities:
                    if not _compatible_entity_types(attacker_entity, victim_entity):
                        continue
                    mutated_vars = copy.deepcopy(variables)
                    _set_path(mutated_vars, path, victim_entity.get("value"))
                    request = _operation_request(op, variables=mutated_vars)
                    response_source = req_by_source.get(str(op.get("source_artifact") or ""))
                    if response_source:
                        request.setdefault("response_body", response_source.get("response_body") or response_source.get("body") or "")
                        request.setdefault("status", response_source.get("status"))
                    probe_type = GraphQLAPIProbeType.GRAPHQL_BOLA_VARIABLE
                    candidate = FindingCandidate(
                        candidate_id=stable_id({"type": probe_type.value, "op": op.get("operation_id"), "path": path, "victim": victim_entity.get("value")}, prefix="gqlapi"),
                        title="GraphQL variable BOLA probe",
                        source="graphql_api_engine.graphql_variable_planner",
                        target={"endpoint": op.get("endpoint"), "operationName": op.get("operationName"), "role": "attacker"},
                        hypothesis="Attacker GraphQL operation with victim-owned variable must be denied or sanitized.",
                        impact=_impact_for_entity(victim_entity),
                        safety_classification=SafetyClassification.SAFE_READ.value,
                        metadata={"operation_id": op.get("operation_id"), "variable_path": path, "probe_type": probe_type.value},
                    )
                    probes.append(GraphQLAPIProbe(
                        probe_id=candidate.candidate_id,
                        probe_type=probe_type,
                        candidate=candidate,
                        request=request,
                        operation=copy.deepcopy(op),
                        variable_path=f"variables.{'.'.join(path)}",
                        victim_entity=victim_entity,
                        attacker_entity=attacker_entity,
                        metadata={"original_variables": variables, "mutated_variables": mutated_vars},
                    ))
        return probes

    def _plan_graphql_operation_probes(self, operations: list[dict[str, Any]]) -> list[GraphQLAPIProbe]:
        probes: list[GraphQLAPIProbe] = []
        for op in operations:
            query = str(op.get("query") or "")
            operation_name = str(op.get("operationName") or "")
            kind = str(op.get("kind") or ("mutation" if re.match(r"\s*mutation\b", query, re.IGNORECASE) else "query")).lower()
            if not _has_valid_graphql_payload(op):
                probes.append(self._operation_guard_probe(
                    op,
                    probe_type=GraphQLAPIProbeType.MISSING_GRAPHQL_PAYLOAD,
                    title="Missing GraphQL payload",
                    hypothesis="GraphQL operation cannot be verified without a real recovered query/payload and variables context.",
                    impact="No reportable GraphQL finding without executable operation evidence.",
                    safety_classification=SafetyClassification.SAFE_METADATA.value,
                    metadata={"blocked_reason": "missing_graphql_payload"},
                ))
                continue
            max_power = lab_max_power_enabled()
            if (kind == "mutation" or bool(op.get("state_changing"))) and not max_power:
                probes.append(self._operation_guard_probe(
                    op,
                    probe_type=GraphQLAPIProbeType.MUTATION_BLOCKED,
                    title="GraphQL mutation blocked by default",
                    hypothesis="State-changing GraphQL operations require explicit authorized active mode before execution.",
                    impact="Mutation execution could alter application state and is blocked by safety policy.",
                    safety_classification=SafetyClassification.DESTRUCTIVE_BLOCKED.value,
                    metadata={"blocked_reason": "graphql_mutation_blocked_by_default"},
                ))
                continue
            if not max_power and not op.get("safe_to_replay", True) and not _looks_introspection(query):
                continue
            probe_type: GraphQLAPIProbeType | None = None
            hypothesis = ""
            impact = ""
            if _looks_introspection(query):
                probe_type = GraphQLAPIProbeType.INTROSPECTION_EXPOSURE
                hypothesis = "Production GraphQL schema introspection should not expose sensitive types or mutations."
                impact = "Sensitive schema/resolver discovery may enable authorization bypass planning."
            elif _has_alias_batching(query):
                probe_type = GraphQLAPIProbeType.ALIAS_BATCHING_ABUSE
                hypothesis = "Alias/batched GraphQL access must preserve per-resolver authorization."
                impact = "Potential resolver-level authorization bypass or rate-limit evasion."
            elif _has_fragment_traversal(query):
                probe_type = GraphQLAPIProbeType.FRAGMENT_TRAVERSAL
                hypothesis = "Fragment traversal must not expose private fields outside caller authorization."
                impact = "Potential excessive object property exposure through nested fragments."
            elif PRIVATE_FIELD_RE.search(query):
                probe_type = GraphQLAPIProbeType.EXCESSIVE_FIELDS
                hypothesis = "GraphQL selection includes private-looking fields that require owner/capability validation."
                impact = "Potential excessive object property exposure if unauthorized role receives private fields."
            elif ADMIN_FIELD_RE.search(query + " " + operation_name):
                probe_type = GraphQLAPIProbeType.UNAUTHORIZED_RESOLVER_ACCESS
                hypothesis = "Admin/high-capability resolver access must be denied for lower-privileged roles."
                impact = "Potential unauthorized resolver or admin capability exposure."
            if not probe_type:
                continue
            request = _operation_request(op)
            candidate = FindingCandidate(
                candidate_id=stable_id({"type": probe_type.value, "op": op.get("operation_id"), "query": query[:200]}, prefix="gqlapi"),
                title=probe_type.value.replace("_", " ").title(),
                source="graphql_api_engine.operation_planner",
                target={"endpoint": op.get("endpoint"), "operationName": operation_name, "role": op.get("role", "unknown")},
                hypothesis=hypothesis,
                impact=impact,
                safety_classification=SafetyClassification.SAFE_READ.value,
                metadata={"operation_id": op.get("operation_id"), "probe_type": probe_type.value},
            )
            probes.append(GraphQLAPIProbe(
                probe_id=candidate.candidate_id,
                probe_type=probe_type,
                candidate=candidate,
                request=request,
                operation=copy.deepcopy(op),
            ))
        return probes

    def _plan_rest_parameter_probes(self, requests: list[dict[str, Any]], entities: list[dict[str, Any]]) -> list[GraphQLAPIProbe]:
        attacker_entities = [e for e in entities if e.get("owner_role") == "attacker" and _safe_entity_for_probe(e)]
        victim_entities = [e for e in entities if e.get("owner_role") == "victim" and _safe_entity_for_probe(e)]
        probes: list[GraphQLAPIProbe] = []
        for req in requests:
            method = str(req.get("method") or "GET").upper()
            url = str(req.get("url") or req.get("endpoint") or "")
            if not url or method not in SAFE_METHODS:
                continue
            if "graphql" in url.lower():
                continue
            for attacker in attacker_entities:
                if str(attacker.get("value")) not in json.dumps(req, default=str):
                    continue
                for victim in victim_entities:
                    if not _compatible_entity_types(attacker, victim):
                        continue
                    for variant_name, mutated in _rest_tamper_variants(req, str(attacker.get("value")), str(victim.get("value"))):
                        if mutated == req:
                            continue
                        classification = classify_request(method, str(mutated.get("url") or url), mutated.get("body") or mutated.get("json"))
                        if classification != SafetyClassification.SAFE_READ:
                            continue
                        candidate = FindingCandidate(
                            candidate_id=stable_id({"type": "REST_PARAMETER_TAMPERING", "url": url, "variant": variant_name, "victim": victim.get("value")}, prefix="gqlapi"),
                            title="REST parameter tampering probe",
                            source="graphql_api_engine.rest_parameter_planner",
                            target={"url": mutated.get("url"), "method": method, "role": "attacker"},
                            hypothesis="Attacker REST parameter tampering with victim-owned object must be denied or sanitized.",
                            impact=_impact_for_entity(victim),
                            safety_classification=SafetyClassification.SAFE_READ.value,
                            metadata={"variant": variant_name, "probe_type": GraphQLAPIProbeType.REST_PARAMETER_TAMPERING.value},
                        )
                        probes.append(GraphQLAPIProbe(
                            probe_id=candidate.candidate_id,
                            probe_type=GraphQLAPIProbeType.REST_PARAMETER_TAMPERING,
                            candidate=candidate,
                            request=mutated,
                            victim_entity=victim,
                            attacker_entity=attacker,
                            metadata={"variant": variant_name},
                        ))
        return probes

    def _plan_rest_surface_hints(self, surface: list[dict[str, Any]], requests: list[dict[str, Any]]) -> list[GraphQLAPIProbe]:
        probes: list[GraphQLAPIProbe] = []
        by_url = {str(r.get("url") or r.get("endpoint")): r for r in requests}
        for endpoint in surface:
            method = str(endpoint.get("method") or "GET").upper()
            url = str(endpoint.get("url") or "")
            if not url or method not in SAFE_METHODS:
                continue
            risk = str(endpoint.get("risk_class") or "").lower()
            families = {str(x).lower() for x in endpoint.get("families_candidates") or []}
            capabilities = {str(x).lower() for x in endpoint.get("capability_candidates") or []}
            probe_type: GraphQLAPIProbeType | None = None
            if "admin" in risk or any("admin" in x for x in capabilities | families):
                probe_type = GraphQLAPIProbeType.UNAUTHORIZED_RESOLVER_ACCESS
            elif "mass_assignment" in families or "mass_assignment" in capabilities:
                probe_type = GraphQLAPIProbeType.MASS_ASSIGNMENT_HINT
            elif "method_confusion" in families or "verb" in risk:
                probe_type = GraphQLAPIProbeType.VERB_METHOD_CONFUSION
            if not probe_type:
                continue
            req = copy.deepcopy(by_url.get(url) or {"method": method, "url": url, "role": "attacker"})
            candidate = FindingCandidate(
                candidate_id=stable_id({"type": probe_type.value, "url": url, "method": method}, prefix="gqlapi"),
                title=probe_type.value.replace("_", " ").title(),
                source="graphql_api_engine.surface_hint_planner",
                target={"url": url, "method": method, "role": req.get("role", "unknown")},
                hypothesis="API endpoint requires safe replay and DecisionEngine evaluation before reportability.",
                impact="Potential API authorization or input-validation weakness if unauthorized response markers are observed.",
                safety_classification=SafetyClassification.SAFE_READ.value,
                metadata={"probe_type": probe_type.value, "surface_endpoint": endpoint},
            )
            probes.append(GraphQLAPIProbe(probe_id=candidate.candidate_id, probe_type=probe_type, candidate=candidate, request=req))
        return probes


    def _operation_guard_probe(
        self,
        op: dict[str, Any],
        *,
        probe_type: GraphQLAPIProbeType,
        title: str,
        hypothesis: str,
        impact: str,
        safety_classification: str,
        metadata: dict[str, Any] | None = None,
    ) -> GraphQLAPIProbe:
        request = _operation_request(op) if _has_valid_graphql_payload(op) else {
            "method": str(op.get("method") or "POST").upper(),
            "url": op.get("endpoint") or op.get("url"),
            "role": op.get("role", "unknown"),
            "headers": dict(op.get("headers_required") or op.get("headers") or {}),
        }
        candidate = FindingCandidate(
            candidate_id=stable_id({"type": probe_type.value, "op": op.get("operation_id"), "endpoint": op.get("endpoint"), "operationName": op.get("operationName")}, prefix="gqlapi"),
            title=title,
            source="graphql_api_engine.operation_guard",
            target={"endpoint": op.get("endpoint"), "operationName": op.get("operationName"), "role": op.get("role", "unknown")},
            hypothesis=hypothesis,
            impact=impact,
            safety_classification=safety_classification,
            metadata={"operation_id": op.get("operation_id"), "probe_type": probe_type.value, **dict(metadata or {})},
        )
        return GraphQLAPIProbe(
            probe_id=candidate.candidate_id,
            probe_type=probe_type,
            candidate=candidate,
            request=request,
            operation=copy.deepcopy(op),
            expected_policy="block" if probe_type is GraphQLAPIProbeType.MUTATION_BLOCKED else "recover_or_skip",
            safety_classification=safety_classification,
            metadata=dict(metadata or {}),
        )

    def _evidence_refs(self, probe: GraphQLAPIProbe, execution: Any) -> list[EvidenceRef]:
        seed = {"probe_id": probe.probe_id, "status": execution.status.value, "request": probe.request}
        ref_id = stable_id(seed, prefix="ev_gqlapi")
        if self.evidence_store and execution.status == ExecutorStatus.EXECUTED:
            record = self.evidence_store.add_record(
                request_metadata={
                    "method": probe.request.get("method", "POST"),
                    "url": probe.request.get("url") or probe.request.get("endpoint"),
                    "headers": probe.request.get("headers") or probe.request.get("request_headers") or {},
                },
                response_metadata={
                    "status": probe.request.get("status"),
                    "headers": probe.request.get("response_headers", {}),
                },
                response_body=probe.request.get("response_body") or probe.request.get("body") or "",
                replay_attempt_ids=[f"gqlapi_{probe.probe_id}"],
                role_information={"role": probe.request.get("role", "attacker")},
                owner_markers=[str(probe.victim_entity.get("value"))] if probe.victim_entity else [],
                private_markers=_private_markers_from_text(probe.request.get("response_body") or ""),
                capability_markers=[probe.probe_type.value],
                source="graphql_api_engine",
            )
            return [EvidenceRef(ref_id=record.evidence_id, kind="graphql_api_probe", hash=record.hashes.get("response_body_sha256"))]
        return [EvidenceRef(ref_id=ref_id, kind="graphql_api_probe", metadata={"probe_type": probe.probe_type.value})]


# ------------------------- helpers -------------------------


def _operation_dicts(operations: Iterable[dict[str, Any] | GraphQLOperationArtifact] | None) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for op in operations or []:
        if isinstance(op, GraphQLOperationArtifact):
            out.append(op.to_dict())
        elif isinstance(op, dict):
            out.append(copy.deepcopy(op))
    return out


def _entities(entity_warehouse: Iterable[dict[str, Any]] | dict[str, Any] | None) -> list[dict[str, Any]]:
    if entity_warehouse is None:
        return []
    if isinstance(entity_warehouse, dict):
        if isinstance(entity_warehouse.get("entities"), list):
            return [dict(e) for e in entity_warehouse["entities"] if isinstance(e, dict)]
        groups = entity_warehouse.get("groups")
        if isinstance(groups, dict):
            return [dict(e) for values in groups.values() for e in values if isinstance(e, dict)]
        return []
    return [dict(e) for e in entity_warehouse if isinstance(e, dict)]


def _safe_entity_for_probe(entity: dict[str, Any]) -> bool:
    etype = str(entity.get("type") or "").lower()
    if etype in {"email", "session_id", "api_key_id"}:
        return False
    if entity.get("safe_to_force") is False:
        return False
    return bool(entity.get("value"))


def _compatible_entity_types(left: dict[str, Any], right: dict[str, Any]) -> bool:
    lt = str(left.get("type") or "").lower()
    rt = str(right.get("type") or "").lower()
    if lt == rt:
        return True
    return lt.endswith("_id") and rt.endswith("_id") and lt.replace("_id", "") == rt.replace("_id", "")


def _requests_by_source(requests: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for req in requests:
        for key in ("id", "request_id", "source_artifact"):
            if req.get(key):
                out[str(req[key])] = req
    return out


def _operation_request(op: dict[str, Any], *, variables: dict[str, Any] | None = None) -> dict[str, Any]:
    headers = dict(op.get("headers_required") or {})
    operation_name = str(op.get("operationName") or "")
    headers.setdefault("content-type", "application/json")
    headers.setdefault("apollo-require-preflight", "true")
    headers.setdefault("x-apollo-operation-name", operation_name)
    envelope = {
        "operationName": operation_name,
        "query": str(op.get("query") or ""),
        "variables": copy.deepcopy(variables if variables is not None else op.get("variables") or {}),
    }
    metadata = dict(op.get("metadata") or {})
    request = {
        "id": op.get("source_artifact") or op.get("operation_id"),
        "method": "POST",
        "url": op.get("endpoint"),
        "headers": headers,
        "json": envelope,
        "graphql": envelope,
        "operationName": operation_name,
        "role": op.get("role", "attacker"),
        "state_changing": bool(op.get("state_changing", False)),
        "metadata": metadata,
    }
    if metadata.get("dry_run"):
        request["dry_run"] = True
    if metadata.get("offline"):
        request["offline"] = True
    return request


def _find_variable_path_for_value(obj: Any, value: str, prefix: tuple[str, ...] = ()) -> tuple[str, ...] | None:
    if isinstance(obj, dict):
        for key, val in obj.items():
            path = _find_variable_path_for_value(val, value, prefix + (str(key),))
            if path:
                return path
    elif isinstance(obj, list):
        for idx, val in enumerate(obj):
            path = _find_variable_path_for_value(val, value, prefix + (str(idx),))
            if path:
                return path
    elif str(obj) == value:
        return prefix
    return None


def _set_path(obj: Any, path: tuple[str, ...], value: Any) -> None:
    cur = obj
    for key in path[:-1]:
        cur = cur[int(key)] if isinstance(cur, list) else cur[key]
    last = path[-1]
    if isinstance(cur, list):
        cur[int(last)] = value
    else:
        cur[last] = value


def _rest_tamper_variants(request: dict[str, Any], own_value: str, victim_value: str) -> list[tuple[str, dict[str, Any]]]:
    variants: list[tuple[str, dict[str, Any]]] = []
    base = copy.deepcopy(request)
    url = str(base.get("url") or base.get("endpoint") or "")
    if own_value in url:
        mutated = copy.deepcopy(base)
        mutated["url"] = url.replace(own_value, victim_value)
        variants.append(("path_or_query_substitution", mutated))
    parts = urlsplit(url)
    qs = parse_qs(parts.query, keep_blank_values=True)
    if qs:
        for key, values in qs.items():
            if any(v == own_value for v in values) or key.lower() in ID_KEYS:
                mutated = copy.deepcopy(base)
                new_qs = copy.deepcopy(qs)
                new_qs[key] = list(dict.fromkeys(values + [victim_value]))
                mutated["url"] = urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(new_qs, doseq=True), parts.fragment))
                variants.append(("duplicate_query_parameter", mutated))
                mutated_arr = copy.deepcopy(base)
                arr_qs = copy.deepcopy(qs)
                arr_qs[f"{key}[]"] = [victim_value]
                mutated_arr["url"] = urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(arr_qs, doseq=True), parts.fragment))
                variants.append(("array_query_parameter", mutated_arr))
                mutated_obj = copy.deepcopy(base)
                obj_qs = copy.deepcopy(qs)
                obj_qs[f"{key}[victim]"] = [victim_value]
                mutated_obj["url"] = urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(obj_qs, doseq=True), parts.fragment))
                variants.append(("object_query_parameter", mutated_obj))
    for container_key in ("json", "body"):
        if isinstance(base.get(container_key), dict):
            body = copy.deepcopy(base[container_key])
            if _replace_value_in_obj(body, own_value, victim_value):
                mutated = copy.deepcopy(base)
                mutated[container_key] = body
                variants.append((f"{container_key}_substitution", mutated))
    return variants


def _replace_value_in_obj(obj: Any, old: str, new: str) -> bool:
    changed = False
    if isinstance(obj, dict):
        for key, value in list(obj.items()):
            if isinstance(value, (dict, list)):
                changed = _replace_value_in_obj(value, old, new) or changed
            elif str(value) == old:
                obj[key] = new
                changed = True
    elif isinstance(obj, list):
        for idx, value in enumerate(obj):
            if isinstance(value, (dict, list)):
                changed = _replace_value_in_obj(value, old, new) or changed
            elif str(value) == old:
                obj[idx] = new
                changed = True
    return changed



def _has_valid_graphql_payload(op: dict[str, Any]) -> bool:
    query = str(op.get("query") or "").strip()
    variables = op.get("variables")
    return bool(query and isinstance(variables, dict))


def _pre_execution_guard(probe: GraphQLAPIProbe) -> tuple[FinalStatus, str, dict[str, Any]] | None:
    if probe.probe_type is GraphQLAPIProbeType.MISSING_GRAPHQL_PAYLOAD:
        return (
            FinalStatus.INCONCLUSIVE,
            "missing_graphql_payload",
            {
                "operation_unrecoverable": True,
                "graphql_envelope_recovered": False,
                "missing_payload": True,
                "expected_deny": True,
                "repeatability": 0,
            },
        )
    if probe.probe_type is GraphQLAPIProbeType.MUTATION_BLOCKED:
        if lab_max_power_enabled():
            return None
        return (
            FinalStatus.BLOCKED_BY_SAFETY,
            "graphql_mutation_blocked_by_default",
            {
                "mutation_blocked": True,
                "expected_deny": True,
                "graphql_envelope_recovered": True,
                "repeatability": 0,
            },
        )
    if _mode_for_probe(probe) is ExecutionMode.GRAPHQL_REPLAY and not _valid_readonly_graphql_request(probe.request):
        return (
            FinalStatus.INCONCLUSIVE,
            "invalid_readonly_graphql_payload",
            {
                "operation_unrecoverable": True,
                "graphql_envelope_recovered": False,
                "missing_payload": True,
                "expected_deny": True,
                "repeatability": 0,
            },
        )
    return None


def _valid_readonly_graphql_request(request: dict[str, Any]) -> bool:
    payload = request.get("json") or request.get("graphql") or {}
    if not isinstance(payload, dict):
        return False
    query = str(payload.get("query") or "").strip()
    if not query:
        return False
    if re.match(r"\s*mutation\b", query, re.IGNORECASE):
        return False
    return True

def _mode_for_probe(probe: GraphQLAPIProbe) -> ExecutionMode:
    if probe.probe_type in {
        GraphQLAPIProbeType.GRAPHQL_BOLA_VARIABLE,
        GraphQLAPIProbeType.UNAUTHORIZED_RESOLVER_ACCESS,
        GraphQLAPIProbeType.EXCESSIVE_FIELDS,
        GraphQLAPIProbeType.INTROSPECTION_EXPOSURE,
        GraphQLAPIProbeType.ALIAS_BATCHING_ABUSE,
        GraphQLAPIProbeType.FRAGMENT_TRAVERSAL,
        GraphQLAPIProbeType.GRAPHQL_CSRF_PREFLIGHT_CONFUSION,
    }:
        return ExecutionMode.GRAPHQL_REPLAY
    return ExecutionMode.RAW_HTTP


def _observation_from_probe_execution(probe: GraphQLAPIProbe, execution: Any) -> dict[str, Any]:
    output = execution.output or {}
    adapter = output.get("adapter_result") if isinstance(output, dict) else {}
    adapter_body = ""
    adapter_status = None
    adapter_repeatability = None
    if isinstance(adapter, dict):
        adapter_body = str(adapter.get("body") or "")
        adapter_status = adapter.get("status_code")
        adapter_repeatability = adapter.get("repeatability")
    response_text = str(probe.request.get("response_body") or adapter_body or probe.request.get("body") or "")
    victim_value = str((probe.victim_entity or {}).get("value") or "")
    owner_marker = bool(victim_value and victim_value in response_text)
    private_markers = _private_markers_from_text(response_text)
    unauthorized_field = bool(private_markers) or bool(probe.probe_type in {GraphQLAPIProbeType.EXCESSIVE_FIELDS, GraphQLAPIProbeType.INTROSPECTION_EXPOSURE} and PRIVATE_FIELD_RE.search(response_text))
    graphql_success = bool(isinstance(adapter, dict) and adapter.get("success", True))
    csrf_issue = bool(isinstance(adapter, dict) and str(adapter.get("reason", "")).startswith(("missing_apollo", "missing_content_type")))
    status_code = int(probe.request.get("status") or adapter_status or probe.request.get("response_status") or 200)
    denied = status_code in {401, 403, 404}
    empty = not response_text.strip() and status_code in {200, 204}
    observation = {
        "expected_deny": True,
        "http_status": status_code,
        "status_code": status_code,
        "body": response_text,
        "actual_unauthorized_access": bool(execution.status == ExecutorStatus.EXECUTED and not denied and not empty and (owner_marker or unauthorized_field)),
        "owner_marker_observed": owner_marker,
        "private_marker_observed": bool(private_markers),
        "capability_marker_observed": probe.probe_type in {GraphQLAPIProbeType.UNAUTHORIZED_RESOLVER_ACCESS, GraphQLAPIProbeType.INTROSPECTION_EXPOSURE},
        "unauthorized_resolver_or_field_returned": bool(unauthorized_field),
        "graphql_envelope_recovered": bool(probe.request.get("json", {}).get("query") or probe.request.get("graphql", {}).get("query")),
        "csrf_preflight_issue": csrf_issue,
        "operation_unrecoverable": not graphql_success and probe.probe_type.name.startswith("GRAPHQL"),
        "repeatability": int(adapter_repeatability or 1),
        "refutation_status": "denied" if denied else ("empty_response" if empty else "not_refuted"),
        "private_markers": private_markers,
    }
    if not owner_marker and probe.probe_type in {GraphQLAPIProbeType.GRAPHQL_BOLA_VARIABLE, GraphQLAPIProbeType.REST_PARAMETER_TAMPERING}:
        observation["missing_owner_marker"] = True
    return enrich_decision_signals(
        observation,
        probe_type=probe.probe_type.value,
        request=probe.request,
        execution=execution,
        victim_marker=victim_value,
        capability=probe.probe_type.value,
        expected_policy=probe.expected_policy,
    )


def _private_markers_from_text(text: Any) -> list[str]:
    raw = text if isinstance(text, str) else json.dumps(text, default=str)
    return sorted(set(m.group(1).lower() for m in PRIVATE_FIELD_RE.finditer(raw or "")))


def _impact_for_entity(entity: dict[str, Any]) -> str:
    sensitive = str(entity.get("sensitive_class") or "")
    etype = str(entity.get("type") or "object_id")
    if sensitive:
        return f"Potential unauthorized access to {sensitive} via forced {etype}."
    return f"Potential unauthorized access to foreign {etype}."


def _looks_introspection(query: str) -> bool:
    return "__schema" in query or "__type" in query


def _has_alias_batching(query: str) -> bool:
    # Conservative signal: multiple aliased fields in the same query body.
    return len(re.findall(r"\b[A-Za-z_][A-Za-z0-9_]*\s*:\s*[A-Za-z_][A-Za-z0-9_]*", query or "")) >= 2


def _has_fragment_traversal(query: str) -> bool:
    return "fragment " in (query or "").lower() or "..." in (query or "")


def _dedupe_probes(probes: list[GraphQLAPIProbe]) -> list[GraphQLAPIProbe]:
    seen: set[str] = set()
    out: list[GraphQLAPIProbe] = []
    for probe in probes:
        key = probe.probe_id
        if key in seen:
            continue
        seen.add(key)
        out.append(probe)
    return out
