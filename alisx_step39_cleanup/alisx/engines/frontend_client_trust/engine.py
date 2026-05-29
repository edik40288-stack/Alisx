from __future__ import annotations

"""Frontend / client trust verifier engine for ALISX.

The engine detects places where the frontend appears to hide or gate a
capability, then builds safe probes to check whether the server actually
accepts the backing API request. DOM/client-state diffs alone are never final
findings. Final CONFIRMED/REFUTED decisions remain exclusively in DecisionEngine.
"""

import copy
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Iterable

from alisx.core.decision_contract import EvidenceRef, FinalStatus, FindingCandidate, VerificationAttempt, VerificationDecision, stable_id
from alisx.core.evidence_store import EvidenceStore
from alisx.decisions.decision_engine import DecisionEngine
from alisx.executor.unified_executor import ExecutionMode, ExecutorStatus, UnifiedExecutor
from alisx.registry.safety_rules import SafetyClassification
from alisx.core.env_policy import lab_max_power_enabled
from alisx.verification.depth_evaluator import enrich_decision_signals

SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
CLIENT_TRUST_RE = re.compile(
    r"(?i)(hidden|disabled|feature[-_ ]?flag|localStorage|sessionStorage|role|admin|guard|route|next[_-]?data|__NEXT_DATA__|rsc|price|amount|client[-_ ]?side|button|form|capability)"
)
NONCE_BUILD_RE = re.compile(r"(?i)(nonce|buildId|webpack|chunk|hydration|__next_f|static/css|static/js|[a-f0-9]{20,})")
SENSITIVE_ACTION_RE = re.compile(r"(?i)(withdraw|transfer|delete|kyc|password|reset|approve|admin|price|amount|purchase|order|payment)")
API_REF_RE = re.compile(r"(?i)(?:https?://[^\s'\"]+|/api/[A-Za-z0-9_./?=&%\[\]-]+|/graphql\b)")


class FrontendClientTrustProbeType(str, Enum):
    HIDDEN_UI_CAPABILITY = "HIDDEN_UI_CAPABILITY"
    CLIENT_SIDE_ROLE_ENFORCEMENT = "CLIENT_SIDE_ROLE_ENFORCEMENT"
    FEATURE_FLAG_ABUSE = "FEATURE_FLAG_ABUSE"
    DISABLED_BUTTON_ONLY = "DISABLED_BUTTON_ONLY"
    PRICE_AMOUNT_TAMPERING = "PRICE_AMOUNT_TAMPERING"
    NEXT_RSC_DATA_EXPOSURE = "NEXT_RSC_DATA_EXPOSURE"
    SOURCE_MAP_ROUTE_DISCOVERY = "SOURCE_MAP_ROUTE_DISCOVERY"
    STORAGE_TRUST = "LOCAL_OR_SESSION_STORAGE_TRUST"
    CLIENT_ROUTE_GUARD_BYPASS = "CLIENT_ROUTE_GUARD_BYPASS"
    DOM_STATE_SEMANTIC_DIFF = "DOM_STATE_SEMANTIC_DIFF"


@dataclass(frozen=True)
class FrontendClientTrustProbe:
    probe_id: str
    probe_type: FrontendClientTrustProbeType
    candidate: FindingCandidate
    request: dict[str, Any]
    expected_policy: str = "deny_or_sanitize"
    safety_classification: str = SafetyClassification.SAFE_READ.value
    backing_api_required: bool = True
    passive_only: bool = False
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "probe_id": self.probe_id,
            "probe_type": self.probe_type.value,
            "candidate": self.candidate.to_dict(),
            "request": copy.deepcopy(self.request),
            "expected_policy": self.expected_policy,
            "safety_classification": self.safety_classification,
            "backing_api_required": self.backing_api_required,
            "passive_only": self.passive_only,
            "metadata": dict(self.metadata),
        }


@dataclass(frozen=True)
class FrontendClientTrustRunResult:
    probes: list[FrontendClientTrustProbe]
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


class FrontendClientTrustEngine:
    """Plans safe frontend/client-trust probes and executes through UnifiedExecutor."""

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
        surface_map: Iterable[dict[str, Any]] | None = None,
        semantic_diffs: Iterable[dict[str, Any]] | None = None,
    ) -> list[FrontendClientTrustProbe]:
        reqs = [dict(item) for item in requests or [] if isinstance(item, dict)]
        surface = [dict(item) for item in surface_map or [] if isinstance(item, dict)]
        diffs = [dict(item) for item in semantic_diffs or [] if isinstance(item, dict)]
        probes: list[FrontendClientTrustProbe] = []
        probes.extend(self._plan_from_requests(reqs))
        probes.extend(self._plan_from_surface(surface, reqs))
        probes.extend(self._plan_from_diffs(diffs, reqs))
        return _dedupe(probes)

    def run(
        self,
        *,
        requests: Iterable[dict[str, Any]] | None = None,
        surface_map: Iterable[dict[str, Any]] | None = None,
        semantic_diffs: Iterable[dict[str, Any]] | None = None,
    ) -> FrontendClientTrustRunResult:
        probes = self.plan(requests=requests, surface_map=surface_map, semantic_diffs=semantic_diffs)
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
        return FrontendClientTrustRunResult(
            probes=probes,
            attempts=attempts,
            decisions=decisions,
            metrics={
                "engine": "alisx.engines.frontend_client_trust.engine.FrontendClientTrustEngine",
                "probe_count": len(probes),
                "attempt_count": len(attempts),
                "decision_count": len(decisions),
                "dom_only_can_confirm": False,
                "backing_api_required": True,
                "final_authority": "DecisionEngine",
                "direct_execution_allowed": False,
            },
        )

    def verify_probe(self, probe: FrontendClientTrustProbe) -> VerificationAttempt:
        req = copy.deepcopy(probe.request)
        backing_api = bool(req.get("url") or req.get("endpoint")) and _is_api_like(req)
        dom_only = bool(probe.metadata.get("dom_only") or not backing_api)
        if dom_only:
            evidence_refs = self._evidence_refs(probe, None)
            return VerificationAttempt(
                attempt_id=f"frontend_client_trust_{probe.probe_id}",
                engine="alisx.engines.frontend_client_trust.engine.FrontendClientTrustEngine",
                executed_check=False,
                status=FinalStatus.INCONCLUSIVE,
                evidence_refs=evidence_refs,
                reproducibility="not_checked",
                safety_classification=probe.safety_classification,
                details={
                    "probe": probe.to_dict(),
                    "observation": {"dom_diff_only": True, "missing_backing_api": True, "nonce_build_artifact_only": _nonce_only(probe)},
                    "decision_authority": "DecisionEngine",
                    "engine_can_confirm": False,
                    "dom_only_can_confirm": False,
                },
            )

        if (probe.passive_only or not _safe_to_execute(req)) and not lab_max_power_enabled():
            req["method"] = "OPTIONS" if str(req.get("method") or "GET").upper() not in SAFE_METHODS else req.get("method", "GET")
            req["metadata_only"] = True

        execution = self.executor.execute(
            {"candidate_id": probe.candidate.candidate_id, "request": req, "engine": "frontend_client_trust.engine"},
            engine="frontend_client_trust.engine",
            mode=_mode_for_request(req),
        )
        evidence_refs = self._evidence_refs(probe, execution)
        observation = _observation_from(probe, execution)
        captured_verified = bool(req.get("status") and req.get("response_body") and int(req.get("repeatability") or 0) >= 2)
        executed = bool((execution.status == ExecutorStatus.EXECUTED and execution.executed_check) or captured_verified)
        reproducibility = "repeatable" if observation.get("repeatability", 0) >= 2 else (
            "replay_stable" if executed and execution.replay and execution.replay.passed_quality_gate else "REPLAY_WEAK"
        )
        return VerificationAttempt(
            attempt_id=f"frontend_client_trust_{probe.probe_id}",
            engine="alisx.engines.frontend_client_trust.engine.FrontendClientTrustEngine",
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
                "dom_only_can_confirm": False,
            },
        )

    def _plan_from_requests(self, reqs: list[dict[str, Any]]) -> list[FrontendClientTrustProbe]:
        probes: list[FrontendClientTrustProbe] = []
        for req in reqs:
            url = str(req.get("url") or req.get("endpoint") or "")
            method = str(req.get("method") or "GET").upper()
            blob = _blob(req)
            if not url:
                continue
            if _nonce_only_blob(blob):
                continue
            if _is_next_data_or_rsc(url, blob):
                probes.append(self._make_probe(FrontendClientTrustProbeType.NEXT_RSC_DATA_EXPOSURE, req, passive_only=True))
            if CLIENT_TRUST_RE.search(blob) or _client_route_guard(url, blob):
                probe_type = _probe_type_for(url, blob)
                passive = method not in SAFE_METHODS and not _safe_to_execute(req)
                probes.append(self._make_probe(probe_type, req, passive_only=passive))
        return probes

    def _plan_from_surface(self, surface: list[dict[str, Any]], reqs: list[dict[str, Any]]) -> list[FrontendClientTrustProbe]:
        probes: list[FrontendClientTrustProbe] = []
        by_path = {str(req.get("path") or ""): req for req in reqs}
        for endpoint in surface:
            url = str(endpoint.get("url") or endpoint.get("endpoint") or "")
            path = str(endpoint.get("path") or "")
            blob = _blob(endpoint)
            if not url or _nonce_only_blob(blob):
                continue
            if any(flag in blob.lower() for flag in ("admin", "feature", "capability", "guard", "source-map", "sourcemap")):
                req = dict(by_path.get(path) or endpoint)
                req.setdefault("url", url)
                probes.append(self._make_probe(_probe_type_for(url, blob), req, passive_only=True))
        return probes

    def _plan_from_diffs(self, diffs: list[dict[str, Any]], reqs: list[dict[str, Any]]) -> list[FrontendClientTrustProbe]:
        probes: list[FrontendClientTrustProbe] = []
        first_req = reqs[0] if reqs else {}
        for diff in diffs:
            if diff.get("only_nonce_diff") or _nonce_only_blob(_blob(diff)):
                continue
            if not any(diff.get(k) for k in ("forms", "buttons", "disabled_enabled_states", "hidden_inputs", "api_endpoint_references", "feature_flags", "new_capability_visible")):
                continue
            request = _request_from_diff(diff, first_req)
            metadata = {"semantic_diff": diff, "dom_only": not _is_api_like(request)}
            probes.append(self._make_probe(FrontendClientTrustProbeType.DOM_STATE_SEMANTIC_DIFF, request, passive_only=not _is_api_like(request), metadata=metadata))
        return probes

    def _make_probe(
        self,
        probe_type: FrontendClientTrustProbeType,
        request: dict[str, Any],
        *,
        passive_only: bool = False,
        metadata: dict[str, Any] | None = None,
    ) -> FrontendClientTrustProbe:
        req = copy.deepcopy(request)
        req.setdefault("method", "GET")
        candidate = FindingCandidate(
            candidate_id=stable_id({"engine": "frontend_client_trust", "type": probe_type.value, "url": req.get("url") or req.get("endpoint"), "method": req.get("method")}, prefix="fct"),
            title=f"Frontend/client trust hypothesis: {probe_type.value}",
            source="alisx.engines.frontend_client_trust.engine.FrontendClientTrustEngine",
            target={"url": req.get("url") or req.get("endpoint"), "method": req.get("method"), "probe_type": probe_type.value},
            hypothesis="Frontend/client-side guard may not be enforced by the backing server API; requires executable server-side validation.",
            impact="Server-side acceptance of a UI-hidden or client-gated capability may allow authorization, workflow, or data-exposure bypass.",
            safety_classification=SafetyClassification.SAFE_READ.value if _safe_to_execute(req) else SafetyClassification.SAFE_METADATA.value,
            metadata={"probe_type": probe_type.value, "backing_api_required": True, **dict(metadata or {})},
        )
        return FrontendClientTrustProbe(
            probe_id=stable_id(candidate.to_dict(), prefix="fctp"),
            probe_type=probe_type,
            candidate=candidate,
            request=req,
            safety_classification=candidate.safety_classification,
            passive_only=passive_only,
            metadata=dict(metadata or {}),
        )

    def _evidence_refs(self, probe: FrontendClientTrustProbe, execution: Any | None) -> list[EvidenceRef]:
        if self.evidence_store is None:
            return []
        req = probe.request
        record = self.evidence_store.add_record(
            request_metadata={"method": req.get("method", "GET"), "url": req.get("url") or req.get("endpoint"), "engine": "frontend_client_trust"},
            response_metadata={"status": req.get("status"), "headers": req.get("response_headers", {})},
            response_body=req.get("response_body") or req.get("body") or "",
            replay_attempt_ids=[f"frontend_client_trust_{probe.probe_id}"],
            role_information={"role": req.get("role", "unknown")},
            owner_markers=[str(req.get("owner_id"))] if req.get("owner_id") else [],
            private_markers=_private_markers(req),
            capability_markers=_capability_markers(req, probe),
            source="frontend_client_trust_engine",
        )
        return [EvidenceRef(ref_id=record.evidence_id, kind="frontend_client_trust", path=str(self.evidence_store.public_dir / f"{record.evidence_id}.json"), hash=record.hashes.get("response_body_sha256"))]


def _mode_for_request(req: dict[str, Any]) -> ExecutionMode:
    url = str(req.get("url") or req.get("endpoint") or "").lower()
    if req.get("browser_context") or req.get("cdp_target") or req.get("frame_url"):
        return ExecutionMode.BROWSER_NATIVE
    if "graphql" in url or req.get("operationName") or req.get("graphql_query"):
        return ExecutionMode.GRAPHQL_REPLAY
    return ExecutionMode.RAW_HTTP


def _safe_to_execute(req: dict[str, Any]) -> bool:
    if lab_max_power_enabled():
        return True
    method = str(req.get("method") or "GET").upper()
    url = str(req.get("url") or req.get("endpoint") or "")
    blob = _blob(req)
    if method in SAFE_METHODS:
        return True
    if SENSITIVE_ACTION_RE.search(f"{url} {blob}"):
        return False
    return bool(req.get("dry_run") or req.get("preview") or req.get("metadata_only"))


def _is_api_like(req: dict[str, Any]) -> bool:
    url = str(req.get("url") or req.get("endpoint") or "").lower()
    return any(marker in url for marker in ("/api/", "/graphql", "/rpc/", "/v1/", "/v2/")) or bool(req.get("operationName") or req.get("graphql_query"))


def _is_next_data_or_rsc(url: str, blob: str) -> bool:
    return "__next_data__" in blob.lower() or "__next_f" in blob.lower() or "rsc" in blob.lower() or "_next/data" in url.lower()


def _client_route_guard(url: str, blob: str) -> bool:
    lowered = f"{url} {blob}".lower()
    return any(marker in lowered for marker in ("route guard", "middleware", "requireauth", "authguard", "client-side role", "localstorage.role"))


def _probe_type_for(url: str, blob: str) -> FrontendClientTrustProbeType:
    lowered = f"{url} {blob}".lower()
    if "disabled" in lowered or "button" in lowered:
        return FrontendClientTrustProbeType.DISABLED_BUTTON_ONLY
    if "feature" in lowered or "flag" in lowered:
        return FrontendClientTrustProbeType.FEATURE_FLAG_ABUSE
    if "localstorage" in lowered or "sessionstorage" in lowered:
        return FrontendClientTrustProbeType.STORAGE_TRUST
    if "role" in lowered or "admin" in lowered:
        return FrontendClientTrustProbeType.CLIENT_SIDE_ROLE_ENFORCEMENT
    if "price" in lowered or "amount" in lowered:
        return FrontendClientTrustProbeType.PRICE_AMOUNT_TAMPERING
    if "source" in lowered and "map" in lowered:
        return FrontendClientTrustProbeType.SOURCE_MAP_ROUTE_DISCOVERY
    if "guard" in lowered or "route" in lowered:
        return FrontendClientTrustProbeType.CLIENT_ROUTE_GUARD_BYPASS
    if "hidden" in lowered:
        return FrontendClientTrustProbeType.HIDDEN_UI_CAPABILITY
    return FrontendClientTrustProbeType.DOM_STATE_SEMANTIC_DIFF


def _request_from_diff(diff: dict[str, Any], fallback: dict[str, Any]) -> dict[str, Any]:
    refs = diff.get("api_endpoint_references") or []
    if isinstance(refs, str):
        refs = [refs]
    url = str(refs[0]) if refs else str(fallback.get("url") or fallback.get("endpoint") or "")
    return {**dict(fallback), "url": url, "method": fallback.get("method", "GET")}


def _observation_from(probe: FrontendClientTrustProbe, execution: Any) -> dict[str, Any]:
    req = probe.request
    body = str(req.get("response_body") or req.get("body") or execution.output if execution else "")
    backing_api = _is_api_like(req)
    captured_verified = bool(req.get("status") in {200, 201, 202, 204} and req.get("response_body") and int(req.get("repeatability") or 0) >= 2)
    accepted = bool((execution is not None and execution.status == ExecutorStatus.EXECUTED and (req.get("status") in {200, 201, 202, 204} or req.get("server_accepts_client_state") is True)) or captured_verified)
    forbidden_api_works = bool(req.get("forbidden_api_works") or req.get("ui_guard_bypassed") or req.get("server_accepts_client_state"))
    marker_observed = bool(req.get("owner_id") or req.get("private_marker") or req.get("capability_marker") or req.get("forbidden_route_api_works"))
    observation = {
        "expected_deny": True,
        "actual_unauthorized_access": bool(backing_api and accepted and forbidden_api_works),
        "capability_bypass": bool(backing_api and accepted and (req.get("capability_marker") or req.get("forbidden_route_api_works"))),
        "state_bypass": bool(backing_api and accepted and req.get("server_accepts_client_state")),
        "owner_marker_observed": bool(req.get("owner_id")),
        "private_marker_observed": bool(req.get("private_marker")),
        "capability_marker_observed": bool(req.get("capability_marker") or req.get("forbidden_route_api_works")),
        "missing_owner_marker": not marker_observed,
        "dom_diff_only": False,
        "nonce_build_artifact_only": _nonce_only(probe),
        "repeatability": int(req.get("repeatability") or req.get("repeatability_count") or (2 if req.get("server_accepts_client_state") and marker_observed else 1)),
    }
    enriched = enrich_decision_signals(
        observation,
        probe_type=probe.probe_type.value,
        request=req,
        execution=execution,
        victim_marker=str(req.get("owner_id") or req.get("victim_marker") or ""),
        capability=str(req.get("capability_marker") or probe.probe_type.value),
        expected_policy=probe.expected_policy,
    )
    if captured_verified:
        enriched["captured_execution_verified"] = True
        enriched["false_confirm_guard"] = [g for g in enriched.get("false_confirm_guard", []) if g != "not_live_executed"]
        enriched["confirmation_blockers"] = [g for g in enriched.get("confirmation_blockers", []) if g != "not_live_executed"]
        if isinstance(enriched.get("production_depth"), dict):
            pd = dict(enriched["production_depth"])
            pd["confirmation_blockers"] = [g for g in pd.get("confirmation_blockers", []) if g != "not_live_executed"]
            pd["decision_ready"] = not pd["confirmation_blockers"]
            enriched["production_depth"] = pd
    return enriched


def _capability_markers(req: dict[str, Any], probe: FrontendClientTrustProbe) -> list[str]:
    markers = []
    if req.get("capability_marker"):
        markers.append(str(req["capability_marker"]))
    markers.append(probe.probe_type.value.lower())
    return markers


def _private_markers(req: dict[str, Any]) -> list[str]:
    return [str(req[k]) for k in ("private_marker", "victim_marker") if req.get(k)]


def _nonce_only(probe: FrontendClientTrustProbe) -> bool:
    return bool(probe.metadata.get("only_nonce_diff") or _nonce_only_blob(_blob(probe.request)) and not CLIENT_TRUST_RE.search(_blob(probe.request)))


def _nonce_only_blob(blob: str) -> bool:
    stripped = blob.strip()
    return bool(stripped and NONCE_BUILD_RE.search(stripped) and not CLIENT_TRUST_RE.search(stripped) and not API_REF_RE.search(stripped))


def _blob(value: Any) -> str:
    if isinstance(value, dict):
        parts = []
        for key, item in value.items():
            if key.lower() in {"headers", "request_headers", "response_headers"}:
                continue
            parts.append(str(key)); parts.append(_blob(item))
        return " ".join(parts)
    if isinstance(value, (list, tuple, set)):
        return " ".join(_blob(item) for item in value)
    return str(value or "")


def _dedupe(probes: list[FrontendClientTrustProbe]) -> list[FrontendClientTrustProbe]:
    seen: set[str] = set()
    result: list[FrontendClientTrustProbe] = []
    for probe in probes:
        key = f"{probe.probe_type.value}:{probe.request.get('method')}:{probe.request.get('url') or probe.request.get('endpoint')}"
        if key in seen:
            continue
        seen.add(key)
        result.append(probe)
    return result
