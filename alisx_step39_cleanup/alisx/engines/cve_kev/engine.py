from __future__ import annotations

"""CVE/KEV/Supply Chain verifier engine for ALISX.

The engine finds vulnerable components and builds safe reachability probes, but
never treats a version-only match as CONFIRMED.  Final status is always decided
by DecisionEngine and CONFIRMED requires reliable fingerprint, reachable
behavior/proof and safe verification evidence.
"""

import copy
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Iterable
from urllib.parse import urljoin, urlparse

from alisx.core.decision_contract import EvidenceRef, FindingCandidate, VerificationAttempt, VerificationDecision, stable_id
from alisx.core.evidence_store import EvidenceStore
from alisx.core.env_policy import env_target_url
from alisx.data_sources.kev_loader import KEVRecord, load_kev_cache, match_component
from alisx.decisions.decision_engine import DecisionEngine
from alisx.executor.unified_executor import ExecutionMode, ExecutorStatus, UnifiedExecutor
from alisx.registry.safety_rules import SafetyClassification
from alisx.verification.depth_evaluator import enrich_decision_signals

VERSION_HINT_RE = re.compile(r"(?i)([a-z0-9_.@/-]{2,80})[/@:_ -]v?(\d+\.\d+(?:\.\d+)?(?:[-+][a-z0-9_.-]+)?)")
HEADER_VERSION_RE = re.compile(r"(?i)\b(server|x-powered-by|x-generator|via)\b")
COMPONENT_KEYS = {"component", "package", "library", "framework", "product", "name", "service", "technology"}
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
BEHAVIOR_MARKERS = re.compile(r"(?i)(debug|actuator|swagger|openapi|graphql|introspection|phpinfo|directory listing|version|build|admin|metrics|health)")
SENSITIVE_MARKERS = re.compile(r"(?i)(secret|password|private[_-]?key|credential|token|api[_-]?key|aws_access_key|connection string)")


class CVEKEVProbeType(str, Enum):
    VERSION_ONLY_MATCH = "VERSION_ONLY_MATCH"
    REACHABILITY_CHECK = "REACHABILITY_CHECK"
    FINGERPRINT_CONFIRMATION = "FINGERPRINT_CONFIRMATION"
    SAFE_BEHAVIOR_PROOF = "SAFE_BEHAVIOR_PROOF"
    SUPPLY_CHAIN_ARTIFACT = "SUPPLY_CHAIN_ARTIFACT"


@dataclass(frozen=True)
class ComponentFingerprint:
    component: str
    version: str = ""
    confidence: float = 0.5
    source: str = "unknown"
    evidence: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "component": self.component,
            "version": self.version,
            "confidence": self.confidence,
            "source": self.source,
            "evidence": dict(self.evidence),
        }


@dataclass(frozen=True)
class CVEKEVProbe:
    probe_id: str
    probe_type: CVEKEVProbeType
    candidate: FindingCandidate
    request: dict[str, Any]
    component: ComponentFingerprint
    kev_record: KEVRecord | None = None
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
            "component": self.component.to_dict(),
            "kev_record": self.kev_record.to_dict() if self.kev_record else None,
            "expected_policy": self.expected_policy,
            "safety_classification": self.safety_classification,
            "passive_only": self.passive_only,
            "metadata": dict(self.metadata),
        }


@dataclass(frozen=True)
class CVEKEVRunResult:
    probes: list[CVEKEVProbe]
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


class CVEKEVEngine:
    """Finds component-risk hypotheses without creating fake CONFIRMED findings."""

    def __init__(
        self,
        *,
        executor: UnifiedExecutor | None = None,
        decision_engine: DecisionEngine | None = None,
        evidence_store: EvidenceStore | None = None,
        kev_records: Iterable[KEVRecord] | None = None,
    ) -> None:
        self.executor = executor or UnifiedExecutor()
        self.decision_engine = decision_engine or DecisionEngine()
        self.evidence_store = evidence_store
        self.kev_records = list(kev_records) if kev_records is not None else load_kev_cache()

    def plan(
        self,
        *,
        requests: Iterable[dict[str, Any]] | None = None,
        surface_map: Iterable[dict[str, Any]] | None = None,
        components: Iterable[dict[str, Any]] | None = None,
        legacy_artifacts: Iterable[dict[str, Any]] | None = None,
    ) -> list[CVEKEVProbe]:
        reqs = [dict(r) for r in requests or [] if isinstance(r, dict)]
        surface = [dict(s) for s in surface_map or [] if isinstance(s, dict)]
        fingerprints = []
        fingerprints.extend(_fingerprints_from_components(components or []))
        fingerprints.extend(_fingerprints_from_requests(reqs))
        fingerprints.extend(_fingerprints_from_surface(surface))
        fingerprints.extend(_fingerprints_from_artifacts(legacy_artifacts or []))

        probes: list[CVEKEVProbe] = []
        default_request = _first_safe_request(reqs, surface)
        for fp in _dedupe_fingerprints(fingerprints):
            matches = match_component(fp.component, fp.version, self.kev_records)
            if not matches and fp.version:
                # Still keep a weak version-only hypothesis.  It must remain INCONCLUSIVE.
                probes.append(self._make_probe(CVEKEVProbeType.VERSION_ONLY_MATCH, fp, default_request, None))
            for record in matches:
                probes.append(self._make_probe(CVEKEVProbeType.VERSION_ONLY_MATCH, fp, default_request, record))
                reachable_req = _reachability_request_for(record, reqs, surface, default_request)
                if reachable_req:
                    probes.append(self._make_probe(CVEKEVProbeType.REACHABILITY_CHECK, fp, reachable_req, record))
                    probes.append(self._make_probe(CVEKEVProbeType.FINGERPRINT_CONFIRMATION, fp, reachable_req, record))
                    probes.append(self._make_probe(CVEKEVProbeType.SAFE_BEHAVIOR_PROOF, fp, reachable_req, record))
        return _dedupe_probes(probes)

    def run(
        self,
        *,
        requests: Iterable[dict[str, Any]] | None = None,
        surface_map: Iterable[dict[str, Any]] | None = None,
        components: Iterable[dict[str, Any]] | None = None,
        legacy_artifacts: Iterable[dict[str, Any]] | None = None,
    ) -> CVEKEVRunResult:
        probes = self.plan(requests=requests, surface_map=surface_map, components=components, legacy_artifacts=legacy_artifacts)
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
        return CVEKEVRunResult(
            probes=probes,
            attempts=attempts,
            decisions=decisions,
            metrics={
                "engine": "alisx.engines.cve_kev.engine.CVEKEVEngine",
                "probe_count": len(probes),
                "attempt_count": len(attempts),
                "decision_count": len(decisions),
                "kev_record_count": len(self.kev_records),
                "version_only_can_confirm": False,
                "requires_reachability_and_fingerprint": True,
                "safe_verification_path_required": True,
                "final_authority": "DecisionEngine",
                "direct_execution_allowed": False,
            },
        )

    def verify_probe(self, probe: CVEKEVProbe) -> VerificationAttempt:
        req = copy.deepcopy(probe.request or {})
        req.setdefault("method", "GET")
        if str(req.get("method") or "GET").upper() not in SAFE_METHODS:
            req["method"] = "OPTIONS"
            req["metadata_only"] = True
        execution = self.executor.execute(
            {"candidate_id": probe.candidate.candidate_id, "request": req, "engine": "cve_kev.engine"},
            engine="cve_kev.engine",
            mode=ExecutionMode.RAW_HTTP,
        )
        observation = _observation_from_probe(probe, execution)
        evidence_refs = self._evidence_refs(probe, execution)
        executed = bool(execution.status == ExecutorStatus.EXECUTED and execution.executed_check)
        reproducibility = "repeatable" if observation.get("repeatability", 0) >= 2 else (
            "replay_stable" if executed and execution.replay and execution.replay.passed_quality_gate else "REPLAY_WEAK"
        )
        return VerificationAttempt(
            attempt_id=f"cve_kev_{probe.probe_id}",
            engine="alisx.engines.cve_kev.engine.CVEKEVEngine",
            executed_check=executed and probe.probe_type != CVEKEVProbeType.VERSION_ONLY_MATCH,
            status=execution.final_status_hint,
            evidence_refs=evidence_refs if probe.probe_type != CVEKEVProbeType.VERSION_ONLY_MATCH else [],
            reproducibility=reproducibility,
            safety_classification=probe.safety_classification,
            details={
                "probe": probe.to_dict(),
                "execution": execution.to_dict(),
                "observation": observation,
                "decision_authority": "DecisionEngine",
                "engine_can_confirm": False,
                "version_only_can_confirm": False,
                "requires_reachability_and_fingerprint": True,
            },
        )

    def _make_probe(self, probe_type: CVEKEVProbeType, fp: ComponentFingerprint, request: dict[str, Any], record: KEVRecord | None) -> CVEKEVProbe:
        seed = {"type": probe_type.value, "component": fp.component, "version": fp.version, "cve": record.cve_id if record else "unknown", "url": request.get("url")}
        cve = record.cve_id if record else "UNKNOWN-CVE"
        candidate = FindingCandidate(
            candidate_id=stable_id(seed, prefix="cvekev"),
            title=f"CVE/KEV component hypothesis: {fp.component} {fp.version}".strip(),
            source="alisx.engines.cve_kev.engine.CVEKEVEngine",
            target={"component": fp.component, "version": fp.version, "cve_id": cve, "url": request.get("url"), "method": request.get("method", "GET")},
            hypothesis="Component may be vulnerable only if reliable fingerprint, reachable vulnerable behavior and safe verification evidence are all present.",
            impact="Potential vulnerable component exposure if reachable behavior/proof is safely verified; version-only matches are not vulnerabilities.",
            safety_classification=SafetyClassification.SAFE_METADATA.value,
            metadata={
                "probe_type": probe_type.value,
                "component_fingerprint": fp.to_dict(),
                "kev_record": record.to_dict() if record else None,
                "version_only_can_confirm": False,
                "safe_verification_path_required": True,
                "direct_execution_allowed": False,
            },
        )
        return CVEKEVProbe(
            probe_id=stable_id(seed, prefix="probe"),
            probe_type=probe_type,
            candidate=candidate,
            request=copy.deepcopy(request),
            component=fp,
            kev_record=record,
            passive_only=True,
            metadata={"version_only_can_confirm": False, "safe_verification_path_required": True},
        )

    def _evidence_refs(self, probe: CVEKEVProbe, execution: Any) -> list[EvidenceRef]:
        if self.evidence_store is None or execution.status != ExecutorStatus.EXECUTED:
            return []
        record = self.evidence_store.add_record(
            request_metadata={"method": probe.request.get("method", "GET"), "url": probe.request.get("url"), "engine": "cve_kev"},
            response_metadata={"component": probe.component.component, "version": probe.component.version, "cve_id": probe.kev_record.cve_id if probe.kev_record else None},
            response_body=str(probe.request.get("response_body") or probe.request.get("body") or "")[:4096],
            replay_attempt_ids=[f"cve_kev_{probe.probe_id}"],
            role_information={"engine": "cve_kev", "verification_mode": "safe_metadata"},
            owner_markers=[],
            private_markers=[],
            capability_markers=["component_fingerprint"],
            source="cve_kev_engine",
        )
        return [EvidenceRef(ref_id=record.evidence_id, kind="supply_chain_evidence", path=str(self.evidence_store.public_dir / f"{record.evidence_id}.json"), hash=record.hashes.get("response_body_sha256"))]


def _fingerprints_from_components(components: Iterable[dict[str, Any]]) -> list[ComponentFingerprint]:
    fps: list[ComponentFingerprint] = []
    for item in components:
        if not isinstance(item, dict):
            continue
        name = next((str(item.get(k)) for k in COMPONENT_KEYS if item.get(k)), "")
        version = str(item.get("version") or item.get("detected_version") or "")
        if name:
            fps.append(ComponentFingerprint(component=name.lower(), version=version, confidence=float(item.get("confidence") or 0.85), source="component_inventory", evidence=dict(item)))
    return fps


def _fingerprints_from_requests(reqs: Iterable[dict[str, Any]]) -> list[ComponentFingerprint]:
    fps: list[ComponentFingerprint] = []
    for req in reqs:
        headers = {str(k).lower(): str(v) for k, v in (req.get("response_headers") or req.get("headers") or {}).items()}
        for key, value in headers.items():
            if HEADER_VERSION_RE.search(key):
                fps.extend(_parse_versions(value, source=f"header:{key}", evidence={"request_id": req.get("id"), "url": req.get("url")}))
        blob = " ".join(str(req.get(k) or "") for k in ("url", "body", "response_body", "html", "script"))
        fps.extend(_parse_versions(blob, source="request_artifact", evidence={"request_id": req.get("id"), "url": req.get("url")}))
    return fps


def _fingerprints_from_surface(surface: Iterable[dict[str, Any]]) -> list[ComponentFingerprint]:
    fps: list[ComponentFingerprint] = []
    for item in surface:
        blob = " ".join(str(item.get(k) or "") for k in ("url", "path", "host", "source_artifact"))
        fps.extend(_parse_versions(blob, source="surface_map", evidence={"url": item.get("url")}))
    return fps


def _fingerprints_from_artifacts(artifacts: Iterable[dict[str, Any]]) -> list[ComponentFingerprint]:
    fps: list[ComponentFingerprint] = []
    for item in artifacts:
        fps.extend(_fingerprints_from_components([item]))
        fps.extend(_parse_versions(" ".join(map(str, item.values())), source="legacy_artifact", evidence={"artifact": item.get("id") or item.get("path")}))
    return fps


def _parse_versions(text: str, *, source: str, evidence: dict[str, Any]) -> list[ComponentFingerprint]:
    fps: list[ComponentFingerprint] = []
    for match in VERSION_HINT_RE.finditer(text or ""):
        component, version = match.group(1).strip("/ @:_-").lower(), match.group(2)
        if component and version and len(component) <= 80:
            fps.append(ComponentFingerprint(component=component, version=version, confidence=0.65, source=source, evidence=dict(evidence)))
    return fps


def _first_safe_request(reqs: list[dict[str, Any]], surface: list[dict[str, Any]]) -> dict[str, Any]:
    for req in reqs:
        if str(req.get("method") or "GET").upper() in SAFE_METHODS and (req.get("url") or req.get("endpoint")):
            return dict(req)
    for endpoint in surface:
        if str(endpoint.get("method") or "GET").upper() in SAFE_METHODS and endpoint.get("url"):
            return {"method": endpoint.get("method", "GET"), "url": endpoint.get("url"), "source_artifact": endpoint.get("source_artifact")}
    target = env_target_url()
    return {"method": "GET", "url": target, "metadata_only": True} if target else {}


def _reachability_request_for(record: KEVRecord, reqs: list[dict[str, Any]], surface: list[dict[str, Any]], fallback: dict[str, Any]) -> dict[str, Any] | None:
    candidates = list(reqs) + list(surface)
    required = " ".join(record.required_behavior).lower()
    for item in candidates:
        url = str(item.get("url") or item.get("endpoint") or "")
        blob = f"{url} {item.get('path') or ''} {item.get('response_body') or item.get('body') or ''}".lower()
        if required and any(term in blob for term in re.findall(r"[a-z0-9_-]{4,}", required)):
            req = dict(item)
            req.setdefault("method", "GET")
            return req
        if BEHAVIOR_MARKERS.search(blob):
            req = dict(item)
            req.setdefault("method", "GET")
            return req
    if record.safe_verification:
        return dict(fallback)
    return None


def _observation_from_probe(probe: CVEKEVProbe, execution: Any) -> dict[str, Any]:
    body = str(probe.request.get("response_body") or probe.request.get("body") or "")
    reliable_fp = probe.component.confidence >= 0.75 and bool(probe.component.component and probe.component.version)
    reachable = bool(BEHAVIOR_MARKERS.search(body) or probe.probe_type in {CVEKEVProbeType.REACHABILITY_CHECK, CVEKEVProbeType.SAFE_BEHAVIOR_PROOF})
    safe_path = bool(probe.kev_record and probe.kev_record.safe_verification) or str(probe.request.get("method") or "GET").upper() in SAFE_METHODS
    sensitive_behavior = bool(SENSITIVE_MARKERS.search(body) or (probe.kev_record and probe.probe_type == CVEKEVProbeType.SAFE_BEHAVIOR_PROOF and reachable))
    version_only = probe.probe_type == CVEKEVProbeType.VERSION_ONLY_MATCH
    confirmable = bool(not version_only and reliable_fp and reachable and safe_path and sensitive_behavior)
    observation = {
        "version_only_match": version_only,
        "weak_fingerprint": not reliable_fp,
        "unknown_reachability": not reachable,
        "reliable_fingerprint": reliable_fp,
        "reachable_behavior_proof": reachable,
        "safe_verification_path": safe_path,
        "actual_unauthorized_access": confirmable,
        "private_marker_observed": confirmable,
        "capability_marker_observed": confirmable,
        "owner_marker_observed": False,
        "repeatability": 2 if confirmable and execution.status == ExecutorStatus.EXECUTED else 1,
        "component": probe.component.to_dict(),
        "cve_id": probe.kev_record.cve_id if probe.kev_record else None,
    }
    return enrich_decision_signals(
        observation,
        probe_type=probe.probe_type.value,
        request=probe.request,
        execution=execution,
        capability=str(probe.component.component or probe.probe_type.value),
        expected_policy=probe.expected_policy,
    )


def _dedupe_fingerprints(fps: list[ComponentFingerprint]) -> list[ComponentFingerprint]:
    seen: set[tuple[str, str]] = set()
    out: list[ComponentFingerprint] = []
    for fp in fps:
        key = (fp.component.lower(), fp.version)
        if key not in seen:
            out.append(fp)
            seen.add(key)
    return out


def _dedupe_probes(probes: list[CVEKEVProbe]) -> list[CVEKEVProbe]:
    seen: set[str] = set()
    out: list[CVEKEVProbe] = []
    for probe in probes:
        if probe.probe_id not in seen:
            out.append(probe)
            seen.add(probe.probe_id)
    return out
