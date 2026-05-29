from __future__ import annotations

"""Misconfiguration verifier engine for ALISX.

Plans low-risk checks for debug paths, CORS, security headers, source maps,
GraphQL introspection, verbose errors and public build artifacts.  It does not
emit final CONFIRMED/REFUTED findings; every executable probe goes through the
UnifiedExecutor and every final verdict stays with DecisionEngine.
"""

import copy
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Iterable
from urllib.parse import urlparse, urlunparse

from alisx.core.decision_contract import EvidenceRef, FindingCandidate, VerificationAttempt, VerificationDecision, stable_id
from alisx.core.evidence_store import EvidenceStore
from alisx.decisions.decision_engine import DecisionEngine
from alisx.executor.unified_executor import ExecutionMode, ExecutorStatus, UnifiedExecutor
from alisx.registry.safety_rules import SafetyClassification
from alisx.core.env_policy import lab_max_power_enabled
from alisx.verification.depth_evaluator import enrich_decision_signals

DEBUG_PATHS = (
    "/debug",
    "/actuator",
    "/actuator/env",
    "/health",
    "/metrics",
    "/swagger",
    "/api-docs",
    "/openapi.json",
    "/.well-known/security.txt",
    "/phpinfo.php",
)
SOURCE_MAP_RE = re.compile(r"(?:^|/)[^/?#]+\.map(?:[?#]|$)|sourceMappingURL=([^\s]+\.map)", re.I)
GRAPHQL_RE = re.compile(r"graphql", re.I)
ADMIN_OR_CONFIG_RE = re.compile(r"\b(admin|debug|actuator|swagger|api-docs|openapi|metrics|phpinfo|\.env|config|backup|directory listing)\b", re.I)
SECRET_RE = re.compile(r"(?i)(api[_-]?key|secret|private[_-]?key|password|token|credential|aws_access_key|hidden admin|internal endpoint)")
PRIVATE_MARKER_RE = re.compile(r"(?i)(user[_-]?id|account[_-]?id|wallet[_-]?id|email|balance|kyc|session|private|profile)")
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


class MisconfigProbeType(str, Enum):
    DEBUG_PATH = "DEBUG_PATH"
    CORS_REFLECTION = "CORS_REFLECTION"
    SECURITY_HEADERS = "SECURITY_HEADERS"
    SOURCE_MAP = "SOURCE_MAP"
    GRAPHQL_INTROSPECTION = "GRAPHQL_INTROSPECTION"
    VERBOSE_ERROR = "VERBOSE_ERROR"
    ADMIN_PANEL = "ADMIN_PANEL"
    DIRECTORY_LISTING = "DIRECTORY_LISTING"
    EXPOSED_ENV_CONFIG = "EXPOSED_ENV_CONFIG"
    PUBLIC_BUILD_ARTIFACT = "PUBLIC_BUILD_ARTIFACT"
    CLOUD_BUCKET = "CLOUD_BUCKET"


@dataclass(frozen=True)
class MisconfigProbe:
    probe_id: str
    probe_type: MisconfigProbeType
    candidate: FindingCandidate
    request: dict[str, Any]
    expected_policy: str = "deny_or_sanitize"
    safety_classification: str = SafetyClassification.SAFE_METADATA.value
    passive_only: bool = True
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "probe_id": self.probe_id,
            "probe_type": self.probe_type.value,
            "candidate": self.candidate.to_dict(),
            "request": copy.deepcopy(self.request),
            "expected_policy": self.expected_policy,
            "safety_classification": self.safety_classification,
            "passive_only": self.passive_only,
            "metadata": dict(self.metadata),
        }


@dataclass(frozen=True)
class MisconfigRunResult:
    probes: list[MisconfigProbe]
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


class MisconfigurationEngine:
    """Plans passive/safe misconfiguration probes and routes execution centrally."""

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
    ) -> list[MisconfigProbe]:
        reqs = [dict(r) for r in requests or [] if isinstance(r, dict)]
        surface = [dict(s) for s in surface_map or [] if isinstance(s, dict)]
        probes: list[MisconfigProbe] = []
        probes.extend(self._plan_from_requests(reqs))
        probes.extend(self._plan_from_surface(surface, reqs))
        probes.extend(self._plan_debug_paths(reqs, surface))
        return _dedupe(probes)

    def run(
        self,
        *,
        requests: Iterable[dict[str, Any]] | None = None,
        surface_map: Iterable[dict[str, Any]] | None = None,
    ) -> MisconfigRunResult:
        probes = self.plan(requests=requests, surface_map=surface_map)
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
        return MisconfigRunResult(
            probes=probes,
            attempts=attempts,
            decisions=decisions,
            metrics={
                "engine": "alisx.engines.misconfig.engine.MisconfigurationEngine",
                "probe_count": len(probes),
                "attempt_count": len(attempts),
                "decision_count": len(decisions),
                "cors_confirmation_requires_private_authenticated_data": True,
                "headers_only_are_hardening": True,
                "final_authority": "DecisionEngine",
                "direct_execution_allowed": False,
            },
        )

    def verify_probe(self, probe: MisconfigProbe) -> VerificationAttempt:
        req = copy.deepcopy(probe.request)
        req.setdefault("method", "GET")
        if probe.passive_only and str(req.get("method") or "GET").upper() not in SAFE_METHODS and not lab_max_power_enabled():
            req["method"] = "OPTIONS"
        # Captured response artifacts are passive evidence, not authorization to
        # perform fresh network requests.  Live probing is allowed only when the
        # caller explicitly provides a probe without captured response fields.
        if (req.get("response_headers") or req.get("response_body") or req.get("response_status")) and not lab_max_power_enabled():
            req.setdefault("dry_run", True)
        if probe.probe_type == MisconfigProbeType.CORS_REFLECTION:
            headers = dict(req.get("headers") or req.get("request_headers") or {})
            headers.setdefault("Origin", probe.metadata.get("attacker_origin", "https://attacker.invalid"))
            req["headers"] = headers
        if probe.probe_type == MisconfigProbeType.GRAPHQL_INTROSPECTION:
            req.setdefault("method", "POST")
            req.setdefault("headers", {"content-type": "application/json", "apollo-require-preflight": "true"})
            req.setdefault("json", {"operationName": "IntrospectionQuery", "query": "query IntrospectionQuery { __schema { types { name } } }", "variables": {}})

        mode = ExecutionMode.GRAPHQL_REPLAY if probe.probe_type == MisconfigProbeType.GRAPHQL_INTROSPECTION else ExecutionMode.RAW_HTTP
        execution = self.executor.execute(
            {"candidate_id": probe.candidate.candidate_id, "request": req, "engine": "misconfig.engine"},
            engine="misconfig.engine",
            mode=mode,
        )
        evidence_refs = self._evidence_refs(probe, execution)
        observation = _observation_from(probe, execution)
        reproducibility = "repeatable" if observation.get("repeatability", 0) >= 2 else (
            "replay_stable" if execution.status == ExecutorStatus.EXECUTED and execution.replay and execution.replay.passed_quality_gate else "REPLAY_WEAK"
        )
        return VerificationAttempt(
            attempt_id=f"misconfig_{probe.probe_id}",
            engine="alisx.engines.misconfig.engine.MisconfigurationEngine",
            executed_check=bool(execution.status == ExecutorStatus.EXECUTED and execution.executed_check),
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
                "headers_only_are_hardening": True,
            },
        )

    def _plan_from_requests(self, reqs: list[dict[str, Any]]) -> list[MisconfigProbe]:
        probes: list[MisconfigProbe] = []
        for req in reqs:
            url = str(req.get("url") or req.get("endpoint") or "")
            if not url:
                continue
            path = urlparse(url).path.lower()
            body = str(req.get("response_body") or req.get("body") or "")
            headers = _headers(req, response=True)
            if path.endswith(".map") or SOURCE_MAP_RE.search(body):
                probes.append(self._make_probe(MisconfigProbeType.SOURCE_MAP, req, impact="Source maps may expose secrets, hidden admin routes or sensitive source paths when evidence proves sensitive content."))
            if GRAPHQL_RE.search(url) or req.get("operationName") or req.get("graphql_query"):
                probes.append(self._make_probe(MisconfigProbeType.GRAPHQL_INTROSPECTION, req, impact="GraphQL introspection may expose sensitive production schema types or mutations."))
            if _cors_reflects_attacker(headers):
                probes.append(self._make_probe(MisconfigProbeType.CORS_REFLECTION, req, impact="CORS can expose authenticated private data only if ACAO reflects attacker origin, ACAC=true and private data is returned."))
            if _missing_security_headers(headers):
                probes.append(self._make_probe(MisconfigProbeType.SECURITY_HEADERS, req, expected_policy="harden", impact="Security headers hardening issue; not critical unless connected to an exploit path."))
            if ADMIN_OR_CONFIG_RE.search(f"{url} {body}"):
                ptype = MisconfigProbeType.ADMIN_PANEL if "admin" in path else MisconfigProbeType.DEBUG_PATH
                if ".env" in path or "config" in path:
                    ptype = MisconfigProbeType.EXPOSED_ENV_CONFIG
                probes.append(self._make_probe(ptype, req, impact="Debug/admin/config exposure may be security relevant when sensitive data or privileged routes are observable."))
            if re.search(r"(?i)Index of /|Directory Listing", body):
                probes.append(self._make_probe(MisconfigProbeType.DIRECTORY_LISTING, req, impact="Directory listing may expose private files or build artifacts if sensitive paths are listed."))
        return probes

    def _plan_from_surface(self, surface: list[dict[str, Any]], reqs: list[dict[str, Any]]) -> list[MisconfigProbe]:
        probes: list[MisconfigProbe] = []
        by_url = {str(r.get("url") or r.get("endpoint")): r for r in reqs}
        for endpoint in surface:
            url = str(endpoint.get("url") or endpoint.get("endpoint") or "")
            if not url:
                continue
            blob = f"{url} {endpoint.get('path','')} {endpoint.get('risk_class','')} {endpoint.get('families_candidates','')}"
            base = by_url.get(url, {"method": endpoint.get("method", "GET"), "url": url})
            if GRAPHQL_RE.search(blob) or endpoint.get("graphql"):
                probes.append(self._make_probe(MisconfigProbeType.GRAPHQL_INTROSPECTION, base))
            if SOURCE_MAP_RE.search(blob) or str(endpoint.get("path", "")).endswith(".map"):
                probes.append(self._make_probe(MisconfigProbeType.SOURCE_MAP, base))
            if ADMIN_OR_CONFIG_RE.search(blob):
                probes.append(self._make_probe(MisconfigProbeType.ADMIN_PANEL if "admin" in blob.lower() else MisconfigProbeType.DEBUG_PATH, base))
        return probes

    def _plan_debug_paths(self, reqs: list[dict[str, Any]], surface: list[dict[str, Any]]) -> list[MisconfigProbe]:
        bases = [str(r.get("url") or r.get("endpoint") or "") for r in reqs] + [str(s.get("url") or s.get("endpoint") or "") for s in surface]
        hosts = []
        for url in bases:
            parsed = urlparse(url)
            if parsed.scheme in {"http", "https"} and parsed.netloc:
                hosts.append(urlunparse((parsed.scheme, parsed.netloc, "", "", "", "")))
        probes: list[MisconfigProbe] = []
        for base in sorted(set(hosts))[:3]:
            for path in DEBUG_PATHS:
                req = {"method": "GET", "url": base.rstrip("/") + path, "metadata_only": True, "dry_run": True}
                probes.append(self._make_probe(MisconfigProbeType.DEBUG_PATH, req, impact="Debug or metadata endpoint exposure requires concrete sensitive response evidence before reportable confirmation."))
        return probes

    def _make_probe(
        self,
        probe_type: MisconfigProbeType,
        request: dict[str, Any],
        *,
        expected_policy: str = "deny_or_sanitize",
        impact: str | None = None,
    ) -> MisconfigProbe:
        url = str(request.get("url") or request.get("endpoint") or "")
        method = str(request.get("method") or "GET").upper()
        candidate = FindingCandidate(
            candidate_id=stable_id({"engine": "misconfig", "type": probe_type.value, "method": method, "url": url}, prefix="misconfig"),
            title=f"Misconfiguration hypothesis: {probe_type.value}",
            source="alisx.engines.misconfig.engine.MisconfigurationEngine",
            target={"url": url, "method": method, "probe_type": probe_type.value},
            hypothesis=_hypothesis_for(probe_type),
            impact=impact or _impact_for(probe_type),
            safety_classification=SafetyClassification.SAFE_METADATA.value,
            metadata={
                "engine_family": "misconfiguration",
                "probe_type": probe_type.value,
                "direct_execution_allowed": False,
                "final_authority": "DecisionEngine",
                "headers_only_are_hardening": probe_type == MisconfigProbeType.SECURITY_HEADERS,
                "bug_type": _bug_type_for(probe_type),
                "misconfig_severity_guard": True,
            },
        )
        return MisconfigProbe(
            probe_id=stable_id({"probe": probe_type.value, "method": method, "url": url}, prefix="mcp"),
            probe_type=probe_type,
            candidate=candidate,
            request=copy.deepcopy(request),
            expected_policy=expected_policy,
            safety_classification=SafetyClassification.SAFE_METADATA.value,
            passive_only=True,
            metadata={"attacker_origin": "https://attacker.invalid"} if probe_type == MisconfigProbeType.CORS_REFLECTION else {},
        )

    def _evidence_refs(self, probe: MisconfigProbe, execution: Any) -> list[EvidenceRef]:
        if self.evidence_store is None or execution.status != ExecutorStatus.EXECUTED:
            return []
        req = probe.request
        record = self.evidence_store.add_record(
            request_metadata={"method": req.get("method", "GET"), "url": req.get("url"), "headers": req.get("headers") or req.get("request_headers") or {}},
            response_metadata={"status": req.get("status"), "headers": req.get("response_headers") or {}},
            response_body=req.get("response_body") or req.get("body") or "",
            replay_attempt_ids=[f"misconfig_{probe.probe_id}"],
            role_information={"role": req.get("role", "unknown")},
            private_markers=_private_markers(req),
            capability_markers=[probe.probe_type.value.lower()],
            source="misconfig_engine",
        )
        return [EvidenceRef(ref_id=record.evidence_id, kind="misconfig_probe", path=str(self.evidence_store.public_dir / f"{record.evidence_id}.json"), hash=record.hashes.get("response_body_sha256"))]


def _bug_type_for(ptype: MisconfigProbeType) -> str:
    if ptype == MisconfigProbeType.CORS_REFLECTION:
        return "CORS"
    if ptype == MisconfigProbeType.SECURITY_HEADERS:
        return "SECURITY_HEADERS"
    if ptype == MisconfigProbeType.SOURCE_MAP:
        return "SOURCE_MAPS"
    if ptype == MisconfigProbeType.GRAPHQL_INTROSPECTION:
        return "GRAPHQL_AUTHZ"
    if ptype in {MisconfigProbeType.DEBUG_PATH, MisconfigProbeType.EXPOSED_ENV_CONFIG, MisconfigProbeType.ADMIN_PANEL, MisconfigProbeType.DIRECTORY_LISTING}:
        return "DEBUG_EXPOSURE"
    return "MISCONFIGURATION"


def _hypothesis_for(ptype: MisconfigProbeType) -> str:
    return {
        MisconfigProbeType.CORS_REFLECTION: "CORS policy may expose authenticated private data if attacker origin is reflected with credentials.",
        MisconfigProbeType.SECURITY_HEADERS: "Missing security headers are hardening signals, not critical findings without an exploit path.",
        MisconfigProbeType.SOURCE_MAP: "Public source maps may expose secrets, hidden admin routes or sensitive source code paths.",
        MisconfigProbeType.GRAPHQL_INTROSPECTION: "Production GraphQL introspection may expose sensitive schema types or mutations.",
    }.get(ptype, "Application may expose debug, admin, config or public build artifacts.")


def _impact_for(ptype: MisconfigProbeType) -> str:
    if ptype == MisconfigProbeType.SECURITY_HEADERS:
        return "Hardening weakness unless a concrete exploit path is demonstrated."
    if ptype == MisconfigProbeType.CORS_REFLECTION:
        return "Potential authenticated data exposure when private/account data is returned with credentialed reflected CORS."
    if ptype == MisconfigProbeType.SOURCE_MAP:
        return "Potential leakage of secrets, internal endpoints, hidden admin routes or sensitive source paths."
    return "Potential exposure of sensitive operational metadata or privileged application surface."


def _headers(req: dict[str, Any], *, response: bool = False) -> dict[str, str]:
    source = req.get("response_headers" if response else "headers") or req.get("headers") or {}
    return {str(k).lower(): str(v) for k, v in dict(source).items()}


def _cors_reflects_attacker(headers: dict[str, str]) -> bool:
    acao = headers.get("access-control-allow-origin", "")
    acac = headers.get("access-control-allow-credentials", "")
    return bool(acao and acao != "*" and acac.lower() == "true")


def _missing_security_headers(headers: dict[str, str]) -> bool:
    if not headers:
        return False
    required = {"content-security-policy", "strict-transport-security", "x-frame-options"}
    return bool(required - set(headers))


def _private_markers(req: dict[str, Any]) -> list[str]:
    text = f"{req.get('response_body') or req.get('body') or ''} {req.get('url') or ''}"
    return sorted(set(m.group(0).lower() for m in PRIVATE_MARKER_RE.finditer(text)))[:10]


def _observation_from(probe: MisconfigProbe, execution: Any) -> dict[str, Any]:
    req = probe.request
    headers = _headers(req, response=True)
    body = str(req.get("response_body") or req.get("body") or "")
    private_markers = _private_markers(req)
    secrets = bool(SECRET_RE.search(body))
    status = int(req.get("status") or req.get("response_status") or 0)
    executed = execution.status == ExecutorStatus.EXECUTED and bool(execution.executed_check)
    # Captured artifacts may show a positive security signal, but they are not
    # final-confirmable until UnifiedExecutor performs live execution. The
    # production depth layer adds not_live_executed to false_confirm_guard.
    cors_reflected = _cors_reflects_attacker(headers)
    cors_private_data = bool(private_markers)
    cors_public_only = probe.probe_type == MisconfigProbeType.CORS_REFLECTION and cors_reflected and not cors_private_data
    cors_confirmable = (
        probe.probe_type == MisconfigProbeType.CORS_REFLECTION
        and cors_reflected
        and cors_private_data
    )
    source_map_confirmable = probe.probe_type == MisconfigProbeType.SOURCE_MAP and secrets
    graphql_schema_sensitive = probe.probe_type == MisconfigProbeType.GRAPHQL_INTROSPECTION and bool(re.search(r"(?i)__schema|mutation|admin|user|wallet|kyc|secret|token", body))
    debug_sensitive = probe.probe_type in {MisconfigProbeType.DEBUG_PATH, MisconfigProbeType.EXPOSED_ENV_CONFIG, MisconfigProbeType.ADMIN_PANEL, MisconfigProbeType.DIRECTORY_LISTING} and (secrets or bool(private_markers)) and status in {200, 206, 301, 302, 0}
    actual_exposure = cors_confirmable or source_map_confirmable or graphql_schema_sensitive or debug_sensitive
    observation = {
        "actual_unauthorized_access": actual_exposure,
        "private_marker_observed": bool(private_markers) or secrets or graphql_schema_sensitive,
        "capability_marker_observed": probe.probe_type in {MisconfigProbeType.GRAPHQL_INTROSPECTION, MisconfigProbeType.ADMIN_PANEL, MisconfigProbeType.DEBUG_PATH} and actual_exposure,
        "owner_marker_observed": False,
        "bug_type": _bug_type_for(probe.probe_type),
        "cors_reflected_attacker_origin": cors_reflected,
        "cors_public_only": cors_public_only,
        "public_object": cors_public_only,
        "cors_private_data_observed": cors_private_data,
        "cors_confirmable_only_with_private_data": probe.probe_type == MisconfigProbeType.CORS_REFLECTION,
        "source_map_sensitive_content": source_map_confirmable,
        "source_map_secret_or_internal_route": source_map_confirmable,
        "missing_csp_only": probe.probe_type == MisconfigProbeType.SECURITY_HEADERS and _missing_security_headers(headers),
        "headers_only_hardening": probe.probe_type == MisconfigProbeType.SECURITY_HEADERS,
        "severity_guard": "hardening" if probe.probe_type == MisconfigProbeType.SECURITY_HEADERS else "evidence_required",
        "repeatability": 2 if actual_exposure else 1,
    }
    return enrich_decision_signals(
        observation,
        probe_type=probe.probe_type.value,
        request=req,
        execution=execution,
        capability=probe.probe_type.value,
        expected_policy=probe.expected_policy,
    )


def _dedupe(probes: list[MisconfigProbe]) -> list[MisconfigProbe]:
    out: list[MisconfigProbe] = []
    seen: set[tuple[str, str]] = set()
    for p in probes:
        key = (p.probe_type.value, str(p.request.get("url") or p.request.get("endpoint")))
        if key in seen:
            continue
        seen.add(key)
        out.append(p)
    return out
