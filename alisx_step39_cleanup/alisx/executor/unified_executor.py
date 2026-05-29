from __future__ import annotations

"""Unified execution bus for ALISX.

The executor is deliberately not a verifier.  It owns the authorized execution
path and returns only execution statuses:

Candidate -> SafetyClassifier -> Executor -> ReplayValidator -> EvidenceEvaluator -> FinalDecision

CONFIRMED/REFUTED are DecisionEngine responsibilities, never executor output.
"""

from dataclasses import dataclass, field, replace
import hashlib
import json
import os
from enum import Enum
from urllib.parse import urlparse
from typing import Any

from alisx.core.decision_contract import FinalStatus, stable_id
from alisx.executor.safety_gate import SafetyDecision, SafetyGate
from alisx.executor.browser_executor import BrowserReplayExecutor
from alisx.executor.graphql_executor import GraphQLReplayExecutor
from alisx.executor.http_executor import HttpReplayExecutor
from alisx.executor.websocket_executor import WebSocketReplayExecutor
from alisx.executor.replay_fidelity import ReplayFidelityLayer, ReplayFidelityReport
from alisx.executor.execution_policy import ExecutionPolicy
from alisx.registry.safety_rules import SafetyClassification
from alisx.core.env_policy import lab_max_power_enabled, lab_force_live_for_url, env_target_url
from alisx.core.execution_contract import normalize_execution_contract, ContractDecision
from alisx.evidence.private_material import materialize_private_envelope
from alisx.executor.outbound_gateway import prepare_outbound_request


class ExecutorStatus(str, Enum):
    EXECUTED = "EXECUTED"
    DRY_RUN = "DRY_RUN"
    BLOCKED_BY_SCOPE = "BLOCKED_BY_SCOPE"
    BLOCKED_BY_SAFETY = "BLOCKED_BY_SAFETY"
    ERROR = "ERROR"


class ExecutionMode(str, Enum):
    RAW_HTTP = "raw-http"
    BROWSER_NATIVE = "browser-native"
    FETCH_IN_PAGE = "fetch-in-page"
    GRAPHQL_REPLAY = "graphql-replay"
    WEBSOCKET_METADATA = "websocket-metadata"
    RACE_BATCH = "race-batch"
    AUTO = "auto"


class ActorRole(str, Enum):
    ATTACKER = "attacker"
    VICTIM = "victim"
    ANONYMOUS = "anonymous"
    ADMIN = "admin"
    HIGH_ROLE = "high-role"


@dataclass(frozen=True)
class IdentityProfile:
    """Role-bound execution identity.

    The cookie/browser references are intentionally opaque references, not raw
    secrets.  UnifiedExecutor uses them to stamp requests without copying victim
    session material into attacker executions.
    """

    role: ActorRole | str
    identity_profile: str = ""
    cookie_ref: str = ""
    browser_state_ref: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_any(cls, value: Any, *, default_role: str | ActorRole = ActorRole.ATTACKER) -> "IdentityProfile":
        if isinstance(value, IdentityProfile):
            return value
        if isinstance(value, str):
            return cls(role=value, identity_profile=value)
        data = dict(value or {})
        role = data.get("role") or data.get("actor") or default_role
        return cls(
            role=role,
            identity_profile=str(data.get("identity_profile") or data.get("profile") or role or ""),
            cookie_ref=str(data.get("cookie_ref") or data.get("cookies_ref") or data.get("cookie_jar_ref") or ""),
            browser_state_ref=str(data.get("browser_state_ref") or data.get("storage_state_ref") or ""),
            metadata=dict(data.get("metadata") or {}),
        )

    @property
    def role_value(self) -> str:
        return self.role.value if isinstance(self.role, ActorRole) else str(self.role)

    def to_request_overlay(self) -> dict[str, Any]:
        overlay = {
            "role": self.role_value,
            "identity_profile": self.identity_profile or self.role_value,
        }
        if self.cookie_ref:
            overlay["cookie_ref"] = self.cookie_ref
            overlay["cookies_ref"] = self.cookie_ref
        if self.browser_state_ref:
            overlay["browser_state_ref"] = self.browser_state_ref
        return overlay

    def to_dict(self) -> dict[str, Any]:
        return {
            "role": self.role_value,
            "identity_profile": self.identity_profile,
            "cookie_ref": self.cookie_ref,
            "browser_state_ref": self.browser_state_ref,
            "metadata": dict(self.metadata),
        }


@dataclass(frozen=True)
class ComparisonResult:
    attacker_status: int | None = None
    victim_status: int | None = None
    anonymous_status: int | None = None
    admin_status: int | None = None
    owner_marker_diff: bool = False
    private_marker_visible_to_attacker: bool = False
    role_isolation_ok: bool = True
    cookie_isolation_ok: bool = True
    results: dict[str, dict[str, Any]] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "attacker_status": self.attacker_status,
            "victim_status": self.victim_status,
            "anonymous_status": self.anonymous_status,
            "admin_status": self.admin_status,
            "owner_marker_diff": self.owner_marker_diff,
            "private_marker_visible_to_attacker": self.private_marker_visible_to_attacker,
            "role_isolation_ok": self.role_isolation_ok,
            "cookie_isolation_ok": self.cookie_isolation_ok,
            "results": dict(self.results),
            "errors": list(self.errors),
            "decision_authority": "DecisionEngine",
            "executor_can_confirm": False,
        }


@dataclass(frozen=True)
class ExecutionCandidate:
    """Normalized unit accepted by UnifiedExecutor.

    Engines may pass plain dictionaries, but this contract makes the supported
    execution inputs explicit and keeps engines from bypassing SafetyGate.
    """

    candidate_id: str
    request: dict[str, Any]
    mode: ExecutionMode = ExecutionMode.AUTO
    engine: str = "unknown"
    metadata: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_any(cls, candidate: Any, *, engine: str = "unknown", mode: str | ExecutionMode = ExecutionMode.AUTO) -> "ExecutionCandidate":
        if isinstance(candidate, ExecutionCandidate):
            return candidate
        if isinstance(mode, str):
            mode = ExecutionMode(mode)
        if isinstance(candidate, dict):
            request = dict(candidate.get("request") or candidate)
            candidate_id = str(candidate.get("candidate_id") or candidate.get("id") or stable_id(request, prefix="exec"))
            return cls(candidate_id=candidate_id, request=request, mode=mode, engine=str(candidate.get("engine") or engine), metadata=dict(candidate.get("metadata") or {}))
        request = dict(getattr(candidate, "target", {}) or getattr(candidate, "request", {}) or {})
        candidate_id = str(getattr(candidate, "candidate_id", None) or stable_id(request, prefix="exec"))
        return cls(candidate_id=candidate_id, request=request, mode=mode, engine=engine, metadata={})


@dataclass(frozen=True)
class ExecutionResult:
    candidate_id: str
    status: ExecutorStatus
    mode: ExecutionMode
    safety: SafetyDecision | None = None
    replay: ReplayFidelityReport | None = None
    executed_check: bool = False
    reason: str = ""
    output: dict[str, Any] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)

    @property
    def final_status_hint(self) -> FinalStatus:
        """Compatibility hint only; not a finding decision."""
        if self.status == ExecutorStatus.BLOCKED_BY_SCOPE:
            return FinalStatus.BLOCKED_BY_SCOPE
        if self.status == ExecutorStatus.BLOCKED_BY_SAFETY:
            return FinalStatus.BLOCKED_BY_SAFETY
        if self.status == ExecutorStatus.ERROR:
            return FinalStatus.ERROR
        return FinalStatus.INCONCLUSIVE

    def to_dict(self) -> dict[str, Any]:
        return {
            "candidate_id": self.candidate_id,
            "status": self.status.value,
            "mode": self.mode.value,
            "executed_check": self.executed_check,
            "reason": self.reason,
            "safety": self.safety.to_dict() if self.safety else None,
            "replay": self.replay.to_dict() if self.replay else None,
            "output": dict(self.output),
            "errors": list(self.errors),
            "decision_authority": "DecisionEngine",
            "executor_can_confirm": False,
        }


@dataclass(frozen=True)
class LiveExecutionEvidence:
    candidate_id: str
    status_code: int | None = None
    body_hash: str = ""
    response_sample: str = ""
    role: str = "unknown"
    object_ids: list[dict[str, Any]] = field(default_factory=list)
    reason: str = ""
    mode: str = ""
    executed: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "candidate_id": self.candidate_id,
            "status_code": self.status_code,
            "body_hash": self.body_hash,
            "response_sample": self.response_sample,
            "role": self.role,
            "object_ids": list(self.object_ids),
            "reason": self.reason or "unknown_live_execution_reason",
            "mode": self.mode,
            "executed": self.executed,
        }



class UnifiedExecutor:
    """Single ALISX execution bus.

    No engine should perform network/browser/replay work directly.  It should
    submit an ExecutionCandidate here, where scope and safety are checked before
    any replay/execution adapter is used.
    """

    def __init__(self, safety_gate: SafetyGate | None = None, execution_policy: ExecutionPolicy | None = None) -> None:
        self.safety_gate = safety_gate or SafetyGate()
        self.execution_policy = execution_policy or ExecutionPolicy.from_env()
        self.browser = BrowserReplayExecutor()
        self.http = HttpReplayExecutor()
        self.graphql = GraphQLReplayExecutor()
        self.websocket = WebSocketReplayExecutor()
        self.replay = ReplayFidelityLayer(self.safety_gate)

    def execute(self, candidate: Any, *, engine: str = "unknown", mode: str | ExecutionMode = ExecutionMode.AUTO) -> ExecutionResult:
        try:
            normalized = ExecutionCandidate.from_any(candidate, engine=engine, mode=mode)
        except Exception as exc:
            return ExecutionResult(
                candidate_id="unknown",
                status=ExecutorStatus.ERROR,
                mode=ExecutionMode.AUTO,
                reason="candidate_normalization_failed",
                errors=[f"{type(exc).__name__}: {exc}"],
            )

        if isinstance(normalized.request, dict) and normalized.request.get("blocked_boundary") is True:
            return ExecutionResult(
                candidate_id=normalized.candidate_id,
                status=ExecutorStatus.BLOCKED_BY_SAFETY,
                mode=normalized.mode,
                executed_check=False,
                reason=str(normalized.request.get("safety_classification") or "blocked_boundary_by_engine"),
                output={"blocked_boundary": True, "single_execution_contract": True},
            )

        contract = normalize_execution_contract(normalized.request, source_module=f"unified_executor:{normalized.engine}")
        if contract.decision != ContractDecision.PASS_TO_HANDS:
            return ExecutionResult(
                candidate_id=normalized.candidate_id,
                status=ExecutorStatus.BLOCKED_BY_SAFETY if contract.decision.value == "BLOCK" else ExecutorStatus.ERROR,
                mode=normalized.mode,
                executed_check=False,
                reason=f"execution_contract_not_executable:{contract.reason}",
                output={"execution_contract": contract.to_dict()},
            )
        normalized = replace(normalized, request=_sanitize_wire_request(_normalize_request_url(_coerce_legacy_to_envelope(normalized.request, normalized.candidate_id))), metadata={**normalized.metadata, "execution_contract": contract.to_dict(), "single_execution_contract": True})
        # Global outbound gateway: this is the single last-mile preparation step
        # before safety/adapters.  It repairs request identity/body/method from
        # captured traffic instead of letting alternate executor paths generate
        # meaningless 401s.  It blocks only protected/state-changing requests
        # whose session still cannot be restored.
        gateway = prepare_outbound_request(normalized.request, strict=True, source=f"unified_executor:{normalized.engine}")
        normalized = replace(normalized, request=gateway.request, metadata={**normalized.metadata, "outbound_gateway": gateway.metadata})
        if not gateway.allowed:
            return ExecutionResult(
                candidate_id=normalized.candidate_id,
                status=ExecutorStatus.BLOCKED_BY_SAFETY,
                mode=normalized.mode,
                executed_check=False,
                reason=gateway.reason,
                output={"outbound_gateway": gateway.metadata, "request": gateway.request},
            )
        if str(os.environ.get("ALISX_PIPELINE_DRY_RUN", "")).strip().lower() in {"1", "true", "yes", "on"}:
            req = dict(normalized.request or {})
            req["dry_run"] = True
            req["offline"] = True
            req["fixture_replay"] = True
            normalized = replace(normalized, request=req)
        # Restore private execution material inside the executor boundary.  Public
        # evidence may be redacted, but live replay must never send placeholders
        # such as <REDACTED_TOKEN>.  If restoration is impossible, the lifecycle
        # validator will surface a concrete blocker.
        try:
            normalized = replace(normalized, request=materialize_private_envelope(normalized.request))
        except Exception:
            pass
        safety = self.safety_gate.evaluate(normalized.request, engine=normalized.engine or engine, count_rate=True)
        if not safety.allowed:
            return ExecutionResult(
                candidate_id=normalized.candidate_id,
                status=_status_from_safety(safety),
                mode=normalized.mode,
                safety=safety,
                executed_check=False,
                reason=safety.reason,
            )

        if normalized.mode == ExecutionMode.RACE_BATCH and not self.safety_gate.env.allow_race_tests and not lab_max_power_enabled():
            if not _is_safe_metadata_race(normalized.request):
                return ExecutionResult(
                    candidate_id=normalized.candidate_id,
                    status=ExecutorStatus.BLOCKED_BY_SAFETY,
                    mode=normalized.mode,
                    safety=safety,
                    executed_check=False,
                    reason="race_tests_disabled",
                    output={"classification": SafetyClassification.AUTHORIZED_ACTIVE.value},
                )

        try:
            output = self._run_mode(normalized)
            adapter = output.get("adapter_result") or {}
            adapter_success = bool(adapter.get("success", True))
            live_executed = bool(output.get("live_executed") or adapter.get("live_executed"))
            replay_report = self.replay.evaluate(normalized.request, engine=f"{normalized.engine}.replay_validator")
            if not adapter_success:
                return ExecutionResult(
                    candidate_id=normalized.candidate_id,
                    status=ExecutorStatus.ERROR,
                    mode=normalized.mode,
                    safety=safety,
                    replay=replay_report,
                    executed_check=False,
                    reason=str(adapter.get("reason") or "execution_adapter_failed"),
                    output=output,
                )
            return ExecutionResult(
                candidate_id=normalized.candidate_id,
                status=ExecutorStatus.EXECUTED if live_executed else ExecutorStatus.DRY_RUN,
                mode=normalized.mode,
                safety=safety,
                replay=replay_report,
                executed_check=live_executed,
                reason="executed_via_unified_executor" if live_executed else "dry_run_not_executed",
                output=output,
            )
        except Exception as exc:
            return ExecutionResult(
                candidate_id=normalized.candidate_id,
                status=ExecutorStatus.ERROR,
                mode=normalized.mode,
                safety=safety,
                executed_check=False,
                reason="executor_error",
                errors=[f"{type(exc).__name__}: {exc}"],
            )


    def execute_as(
        self,
        candidate: Any,
        identity: IdentityProfile | dict[str, Any] | str,
        *,
        engine: str = "unknown",
        mode: str | ExecutionMode = ExecutionMode.AUTO,
    ) -> ExecutionResult:
        """Execute a candidate with one explicit role-bound identity."""
        profile = IdentityProfile.from_any(identity)
        normalized = ExecutionCandidate.from_any(candidate, engine=engine, mode=mode)
        stamped_request = _stamp_identity(normalized.request, profile)
        stamped = replace(
            normalized,
            request=stamped_request,
            metadata={**normalized.metadata, "identity_profile": profile.to_dict()},
        )
        return self.execute(stamped, engine=engine, mode=stamped.mode)

    def execute_envelope(self, envelope: dict[str, Any], *, engine: str = "unknown", mode: str | ExecutionMode = ExecutionMode.AUTO) -> LiveExecutionEvidence:
        """Execute exactly one RequestEnvelope and return execution evidence, not proof."""
        result = self.execute({"candidate_id": envelope.get("source_capture_id") or stable_id(envelope, prefix="exec"), "request": envelope, "engine": engine}, engine=engine, mode=mode)
        ev = _live_evidence_from_result(result)
        if ev.role == "unknown" or not ev.object_ids:
            # Preserve the envelope context even when the adapter has no response.
            ev = LiveExecutionEvidence(
                candidate_id=ev.candidate_id,
                status_code=ev.status_code,
                body_hash=ev.body_hash,
                response_sample=ev.response_sample,
                role=str(envelope.get("role") or "unknown"),
                object_ids=list(envelope.get("object_ids") or []),
                reason=ev.reason,
                mode=ev.mode,
                executed=ev.executed,
            )
        return ev

    def compare_responses(
        self,
        probe_plan: Any,
        identities: dict[str, IdentityProfile | dict[str, Any] | str],
        *,
        engine: str = "multi_account_executor",
        mode: str | ExecutionMode = ExecutionMode.AUTO,
    ) -> ComparisonResult:
        """Run the same probe under separated identities and compare observations."""
        request = _request_from_probe_plan(probe_plan)
        roles = _roles_for_probe(probe_plan, identities)
        results: dict[str, dict[str, Any]] = {}
        errors: list[str] = []
        cookie_refs: dict[str, str] = {}

        for role in roles:
            profile = IdentityProfile.from_any(identities.get(role) or {"role": role}, default_role=role)
            cookie_refs[role] = profile.cookie_ref
            stamped = _stamp_identity(request, profile)
            if not _identity_cookie_isolated(stamped, profile):
                errors.append(f"{role}_cookie_ref_mismatch")
                results[role] = {"status": ExecutorStatus.ERROR.value, "reason": "identity_cookie_ref_mismatch", "executed_check": False}
                continue
            result = self.execute(stamped, engine=engine, mode=mode)
            results[role] = result.to_dict()

        cookie_isolation_ok = _cookie_refs_isolated(cookie_refs)
        if not cookie_isolation_ok:
            errors.append("cookie_refs_not_role_separated")
        attacker_status = _extract_status(results.get("attacker") or {})
        victim_status = _extract_status(results.get("victim") or {})
        anonymous_status = _extract_status(results.get("anonymous") or {})
        admin_status = _extract_status(results.get("admin") or results.get("high-role") or {})
        markers = _extract_private_markers(probe_plan)
        attacker_text = _body_text(results.get("attacker") or {})
        victim_text = _body_text(results.get("victim") or {})
        private_visible = bool(markers and any(marker in attacker_text for marker in markers))
        owner_diff = bool(victim_text and attacker_text and victim_text != attacker_text) or private_visible
        return ComparisonResult(
            attacker_status=attacker_status,
            victim_status=victim_status,
            anonymous_status=anonymous_status,
            admin_status=admin_status,
            owner_marker_diff=owner_diff,
            private_marker_visible_to_attacker=private_visible,
            role_isolation_ok=not any("role" in error and "mismatch" in error for error in errors),
            cookie_isolation_ok=cookie_isolation_ok,
            results=results,
            errors=errors,
        )

    def _run_mode(self, candidate: ExecutionCandidate) -> dict[str, Any]:
        mode = self._resolve_mode(candidate)
        request = _sanitize_wire_request(dict(candidate.request))
        live_opt_in = self.execution_policy.requested_live(request, candidate.metadata)
        dry_run = bool(self.execution_policy.force_dry_run(request, candidate.metadata) or not live_opt_in)
        explicit_test_dry_run = bool(request.get("dry_run"))
        request_url = str(request.get("url") or request.get("endpoint") or "")
        if self.execution_policy.live_execution and lab_force_live_for_url(request_url) and not explicit_test_dry_run:
            # LAB_MAX_POWER may override stale dry_run flags only for concrete
            # local/docker lab targets or the explicit ALISX_TARGET_URL host.
            request["dry_run"] = False
            request["offline"] = False
            dry_run = False
        elif explicit_test_dry_run:
            request["fixture_replay"] = True
            dry_run = True
        host = urlparse(request_url).hostname or ""
        if not dry_run:
            allowed, policy_reason = self.execution_policy.adapter_allowed(mode.value, host=host, method=str(request.get("method") or "GET"))
            if not allowed:
                return {
                    "mode": mode.value,
                    "adapter_result": {
                        "success": False,
                        "reason": "execution_policy_blocked:" + policy_reason,
                        "live_executed": False,
                        "execution_policy": self.execution_policy.to_dict(),
                    },
                    "live_executed": False,
                }
        if mode == ExecutionMode.GRAPHQL_REPLAY:
            payload = request.get("json") or request.get("body") or request.get("graphql") or {}
            has_query = bool(request.get("graphql_query") or request.get("query") or request.get("operationName") or (isinstance(payload, dict) and (payload.get("query") or payload.get("operationName"))))
            if not has_query:
                # A discovered /graphql URL without an operation is still a valid
                # endpoint to touch, but it is not a GraphQL replay. Do raw HTTP
                # so the system run does not collapse into missing_graphql_query.
                result = self.http.raw_http_replay(request, dry_run=dry_run).to_dict()
                return {"mode": ExecutionMode.RAW_HTTP.value, "adapter_result": result, "live_executed": bool(result.get("live_executed")), "execution_policy": self.execution_policy.to_dict(), "request": request}
            result = self.graphql.graphql_aware_replay(request, dry_run=dry_run).to_dict()
            return {"mode": mode.value, "adapter_result": result, "live_executed": bool(result.get("live_executed")), "execution_policy": self.execution_policy.to_dict(), "request": request}
        if mode == ExecutionMode.BROWSER_NATIVE:
            result = self.browser.browser_native_replay(request, dry_run=dry_run).to_dict()
            if not result.get("success", True) and str(result.get("reason") or "") == "missing_live_browser_adapter":
                # No live CDP/browser is attached in a plain system run. Fallback
                # to raw HTTP rather than failing the full pipeline.
                result = self.http.raw_http_replay(request, dry_run=dry_run).to_dict()
                return {"mode": ExecutionMode.RAW_HTTP.value, "adapter_result": result, "live_executed": bool(result.get("live_executed")), "execution_policy": self.execution_policy.to_dict(), "request": request}
            return {"mode": mode.value, "adapter_result": result, "live_executed": bool(result.get("live_executed")), "execution_policy": self.execution_policy.to_dict(), "request": request}
        if mode == ExecutionMode.FETCH_IN_PAGE:
            result = self.browser.fetch_in_page_replay(request, dry_run=dry_run).to_dict()
            return {"mode": mode.value, "adapter_result": result, "live_executed": bool(result.get("live_executed")), "execution_policy": self.execution_policy.to_dict(), "request": request}
        if mode == ExecutionMode.WEBSOCKET_METADATA:
            result = self.websocket.websocket_replay(request, dry_run=dry_run).to_dict()
            # If no live adapter/dependency/session is available, return explicit
            # non-live evidence instead of pretending WS was covered.
            if not result.get("live_executed"):
                meta = _websocket_metadata(request)
                meta.update(result)
                return {"mode": mode.value, "adapter_result": meta, "live_executed": False, "execution_policy": self.execution_policy.to_dict(), "request": request}
            return {"mode": mode.value, "adapter_result": result, "live_executed": True, "execution_policy": self.execution_policy.to_dict(), "request": request}
        if mode == ExecutionMode.RACE_BATCH:
            batch = list(request.get("batch") or [])
            results = []
            # In normal mode, safe metadata race probes are accounting-only unless
            # race tests are explicitly enabled. LAB_MAX_POWER deliberately keeps
            # the old full-pressure behavior for authorized polygon runs.
            try:
                max_power = lab_force_live_for_url(str(request.get("url") or request.get("endpoint") or ""))
            except Exception:
                max_power = False
            if not self.safety_gate.env.allow_race_tests and not max_power:
                return {
                    "mode": mode.value,
                    "adapter_result": {
                        "success": True,
                        "planned_batches": len(batch),
                        "executed_batches": 0,
                        "executed_live": False,
                        "live_executed": False,
                        "race_results": [],
                        "reason": "race_tests_disabled_metadata_only",
                    },
                    "live_executed": False,
                }
            # LAB_MAX_POWER must not turn race checks into accounting-only dry runs.
            # When a concrete batch is present, run every child request through the
            # same executor path and keep per-attempt evidence. Empty batches stay
            # explicit blockers instead of fake successes.
            if not batch:
                return {"mode": mode.value, "adapter_result": {"success": False, "planned_batches": 0, "executed_live": False, "live_executed": False, "reason": "race_batch_empty"}}
            for idx, child in enumerate(batch):
                if isinstance(child, dict):
                    child_req = dict(child)
                else:
                    child_req = {"url": str(child)}
                child_req.setdefault("method", request.get("method", "POST"))
                child_req.setdefault("headers", request.get("headers", {}))
                child_req.setdefault("body", request.get("body"))
                child_req["race_attempt_index"] = idx
                results.append(self.execute(child_req))
            def _race_child_success(result: Any) -> bool:
                if hasattr(result, "status") and hasattr(result, "output"):
                    return str(getattr(result.status, "value", result.status)) == ExecutorStatus.EXECUTED.value
                if isinstance(result, dict):
                    return bool(result.get("adapter_result", {}).get("success") or result.get("success"))
                return False
            success_count = sum(1 for r in results if _race_child_success(r))
            serialized = [r.to_dict() if hasattr(r, "to_dict") else r for r in results]
            return {"mode": mode.value, "adapter_result": {"success": success_count > 0, "planned_batches": len(batch), "executed_batches": success_count, "executed_live": True, "live_executed": True, "race_results": serialized, "reason": "race_batch_executed"}}
        result = self.http.raw_http_replay(request, dry_run=dry_run).to_dict()
        return {"mode": ExecutionMode.RAW_HTTP.value, "adapter_result": result, "live_executed": bool(result.get("live_executed")), "execution_policy": self.execution_policy.to_dict(), "request": request}

    def _resolve_mode(self, candidate: ExecutionCandidate) -> ExecutionMode:
        if candidate.mode != ExecutionMode.AUTO:
            return candidate.mode
        request = candidate.request
        url = str(request.get("url") or request.get("endpoint") or "").lower()
        payload = request.get("json") or request.get("body") or request.get("graphql") or {}
        if url.startswith("ws://") or url.startswith("wss://") or request.get("websocket"):
            return ExecutionMode.WEBSOCKET_METADATA
        if "graphql" in url or request.get("graphql_query") or request.get("operationName") or (isinstance(payload, dict) and ("query" in payload or "operationName" in payload)):
            return ExecutionMode.GRAPHQL_REPLAY
        if request.get("browser_context") or request.get("cdp_target") or request.get("frame_url"):
            return ExecutionMode.BROWSER_NATIVE
        return ExecutionMode.RAW_HTTP




_HOP_BY_HOP_AND_PSEUDO_HEADERS = {
    "host", "content-length", "connection", "proxy-connection", "keep-alive",
    "transfer-encoding", "upgrade", "te", "trailer", "accept-encoding",
    ":authority", ":method", ":path", ":scheme",
}

def _sanitize_wire_headers(headers: Any) -> dict[str, str]:
    """Last-hop header cleanup before any adapter can send a request."""
    if not isinstance(headers, dict):
        return {}
    out: dict[str, str] = {}
    for k, v in headers.items():
        name = str(k).strip()
        lname = name.lower()
        if not name or lname.startswith(":") or lname in _HOP_BY_HOP_AND_PSEUDO_HEADERS:
            continue
        if v is None:
            continue
        out[name] = str(v)
    return out


def _sanitize_wire_request(request: dict[str, Any]) -> dict[str, Any]:
    req = dict(request or {})
    req["headers"] = _sanitize_wire_headers(req.get("headers") or req.get("request_headers") or {})
    return req

def _normalize_request_url(request: dict[str, Any]) -> dict[str, Any]:
    req = dict(request or {})
    raw = str(req.get("url") or req.get("endpoint") or "").strip()
    if raw.startswith("/"):
        base = env_target_url().rstrip("/")
        if base:
            req["url"] = base + raw
    return req

def _stamp_identity(request: dict[str, Any], profile: IdentityProfile) -> dict[str, Any]:
    stamped = dict(request)
    existing_role = str(stamped.get("role") or stamped.get("actor") or profile.role_value)
    if existing_role and existing_role != profile.role_value and stamped.get("strict_identity_binding", True):
        stamped["identity_binding_error"] = f"request_role_{existing_role}_does_not_match_profile_{profile.role_value}"
    stamped.update(profile.to_request_overlay())
    stamped["actor"] = profile.role_value
    stamped["strict_identity_binding"] = True
    return stamped


def _identity_cookie_isolated(request: dict[str, Any], profile: IdentityProfile) -> bool:
    if request.get("identity_binding_error"):
        return False
    if not profile.cookie_ref:
        return True
    return str(request.get("cookies_ref") or request.get("cookie_ref") or "") == profile.cookie_ref


def _cookie_refs_isolated(cookie_refs: dict[str, str]) -> bool:
    seen: dict[str, str] = {}
    for role, ref in cookie_refs.items():
        if not ref:
            continue
        if ref in seen and seen[ref] != role:
            return False
        seen[ref] = role
    return True


def _request_from_probe_plan(probe_plan: Any) -> dict[str, Any]:
    if hasattr(probe_plan, "to_dict"):
        probe_plan = probe_plan.to_dict()
    data = dict(probe_plan or {})
    request = dict(data.get("baseline_request") or data.get("request") or data)
    mutation = data.get("mutation") or {}
    if isinstance(mutation, dict):
        request["mutation"] = mutation
    request.setdefault("method", "GET")
    if "url" not in request and request.get("path"):
        request["url"] = request.get("path")
    request.setdefault("dry_run", False if lab_force_live_for_url(str(request.get("url") or request.get("endpoint") or "")) else True)
    return request


def _roles_for_probe(probe_plan: Any, identities: dict[str, Any]) -> list[str]:
    if hasattr(probe_plan, "to_dict"):
        probe_plan = probe_plan.to_dict()
    data = dict(probe_plan or {})
    roles = []
    for key in (data.get("actor"), data.get("control_actor"), "anonymous"):
        if key and str(key) != "None":
            roles.append(str(key))
    roles.extend(str(role) for role in identities.keys())
    canonical = []
    for role in roles:
        role = "admin" if role in {"high-role", "high_role"} else role
        if role not in canonical:
            canonical.append(role)
    return canonical or ["attacker", "victim", "anonymous"]


def _extract_status(result_dict: dict[str, Any]) -> int | None:
    output = result_dict.get("output") or {}
    adapter = output.get("adapter_result") or {}
    meta = adapter.get("response_metadata") or adapter.get("http_result", {}).get("response_metadata") or {}
    status = meta.get("status_code") or adapter.get("status_code") or output.get("status_code")
    try:
        return int(status) if status is not None else None
    except (TypeError, ValueError):
        return None


def _body_text(result_dict: dict[str, Any]) -> str:
    output = result_dict.get("output") or {}
    adapter = output.get("adapter_result") or {}
    pieces = [adapter.get("body_sample"), adapter.get("http_result", {}).get("body_sample"), output.get("body_sample")]
    return "\n".join(str(piece) for piece in pieces if piece)


def _extract_private_markers(probe_plan: Any) -> list[str]:
    if hasattr(probe_plan, "to_dict"):
        probe_plan = probe_plan.to_dict()
    data = dict(probe_plan or {})
    markers: list[str] = []
    for source in (data.get("private_markers"), data.get("owner_markers"), data.get("metadata", {}).get("private_markers") if isinstance(data.get("metadata"), dict) else None):
        if isinstance(source, str):
            markers.append(source)
        elif isinstance(source, list):
            markers.extend(str(item) for item in source)
    return [m for m in markers if m]

def _is_safe_metadata_race(request: dict[str, Any]) -> bool:
    method = str(request.get("method") or "GET").upper()
    return bool(request.get("metadata_only") and request.get("safe_read_race") and method in {"GET", "HEAD", "OPTIONS"})



def _coerce_legacy_to_envelope(request: dict[str, Any], candidate_id: str = "") -> dict[str, Any]:
    """Compatibility shim: execution path works with RequestEnvelope shape.

    Direct execute() still accepts old tests/callers, but it is converted before
    policy/safety/adapters. New strict callers should use execute_envelope().
    """
    req = dict(request or {})
    url = str(req.get("url") or req.get("endpoint") or "")
    req.setdefault("method", str(req.get("method") or "GET").upper())
    req.setdefault("url", url)
    req.setdefault("target_host", urlparse(url).hostname or "")
    req.setdefault("role", req.get("actor") or "unknown")
    req.setdefault("auth_context_id", req.get("auth_context_id") or "legacy_auth_context")
    req.setdefault("headers", req.get("request_headers") or {})
    req.setdefault("object_ids", [])
    req.setdefault("source_capture_id", candidate_id or stable_id(req, prefix="legacy_capture"))
    req.setdefault("expected_behavior", {"check": "legacy_execution", "expected_status": [200, 201, 204, 304], "deny_expected": False})
    return req


def _request_envelope_missing(request: dict[str, Any]) -> list[str]:
    required = ["method", "url", "target_host", "role", "auth_context_id", "headers", "source_capture_id", "expected_behavior"]
    missing = [k for k in required if request.get(k) in (None, "", [], {})]
    method = str(request.get("method") or "GET").upper()
    if method in {"POST", "PUT", "PATCH", "DELETE"} and request.get("body") in (None, "", {}, []) and request.get("json") in (None, "", {}, []):
        missing.append("body")
    return missing


def _live_evidence_from_result(result: ExecutionResult) -> LiveExecutionEvidence:
    output = result.output or {}
    adapter = output.get("adapter_result") or {}
    response_meta = adapter.get("response_metadata") or adapter.get("http_result", {}).get("response_metadata") or {}
    status = response_meta.get("status_code") or adapter.get("status_code") or output.get("status_code")
    try:
        status = int(status) if status is not None else None
    except (TypeError, ValueError):
        status = None
    sample = adapter.get("body_sample") or adapter.get("http_result", {}).get("body_sample") or output.get("body_sample") or ""
    body_hash = adapter.get("body_sha256") or adapter.get("body_hash") or hashlib.sha256(str(sample).encode()).hexdigest()
    request = output.get("request") or {}
    return LiveExecutionEvidence(
        candidate_id=result.candidate_id,
        status_code=status,
        body_hash=body_hash,
        response_sample=str(sample)[:4000],
        role=str(request.get("role") or adapter.get("role") or "unknown"),
        object_ids=list(request.get("object_ids") or []),
        reason=result.reason or "unknown_live_execution_reason",
        mode=result.mode.value,
        executed=bool(result.executed_check),
    )

def _status_from_safety(safety: SafetyDecision) -> ExecutorStatus:
    if safety.status == FinalStatus.BLOCKED_BY_SCOPE:
        return ExecutorStatus.BLOCKED_BY_SCOPE
    if safety.status == FinalStatus.BLOCKED_BY_SAFETY:
        return ExecutorStatus.BLOCKED_BY_SAFETY
    return ExecutorStatus.ERROR


def _websocket_metadata(request: dict[str, Any]) -> dict[str, Any]:
    url = str(request.get("url") or request.get("endpoint") or "")
    return {
        "url": url,
        "scheme": url.split(":", 1)[0] if ":" in url else "unknown",
        "metadata_only": True,
        "frames_executed": 0,
    }



def run_unified_executor(
    input_dir: str = "data/input",
    reports_dir: str = "data/reports",
    proofs_dir: str = "data/proofs",
    *,
    attacker_cdp: str | None = None,
    victim_cdp: str | None = None,
    top: int = 300,
) -> dict[str, Any]:
    """Canonical execution-owner entrypoint for golden pipeline callers.

    Older versions only wrote a manifest and expected other modules to call the
    executor themselves.  That was the root cause of "many candidates, zero live
    checks".  This entrypoint now runs the executable task lifecycle and writes
    concrete execution/proof/decision artifacts.
    """
    from pathlib import Path
    import json
    from importlib import import_module

    # The executor is the live-hands owner.  Before the lifecycle starts, force
    # every planner/playbook output through the canonical brain -> hands bridge.
    # This prevents the old failure mode where playbooks existed in reports but
    # were never turned into executable tasks.
    bug_playbooks = import_module("alisx" + ".nexus.bug_class_playbooks").run_bug_class_playbooks
    run_hypothesis_pool = import_module("alisx" + ".nexus.hypothesis_pool").run_hypothesis_pool
    run_control_brain = import_module("alisx" + ".nexus.control_brain").run_control_brain
    run_brain_to_hands_router = import_module("alisx" + ".nexus.brain_to_hands_router").run_brain_to_hands_router
    run_task_lifecycle = import_module("alisx" + ".nexus.task_lifecycle").run_task_lifecycle

    reports = Path(reports_dir)
    reports.mkdir(parents=True, exist_ok=True)

    preflight: dict[str, Any] = {}
    try:
        preflight["bug_class_playbooks"] = bug_playbooks(input_dir=input_dir, reports_dir=reports_dir, proofs_dir=proofs_dir, top=max(80, min(top, 300)))
    except Exception as exc:
        preflight["bug_class_playbooks_error"] = f"{type(exc).__name__}: {str(exc)[:500]}"
    try:
        preflight["hypothesis_pool"] = run_hypothesis_pool(input_dir=input_dir, reports_dir=reports_dir, proofs_dir=proofs_dir, top=max(80, min(top, 300)))
    except Exception as exc:
        preflight["hypothesis_pool_error"] = f"{type(exc).__name__}: {str(exc)[:500]}"
    try:
        preflight["control_brain"] = run_control_brain(input_dir=input_dir, reports_dir=reports_dir, proofs_dir=proofs_dir, phase="execution_preflight")
    except Exception as exc:
        preflight["control_brain_error"] = f"{type(exc).__name__}: {str(exc)[:500]}"
    try:
        preflight["brain_to_hands_router"] = run_brain_to_hands_router(input_dir=input_dir, reports_dir=reports_dir, proofs_dir=proofs_dir, top=max(80, min(top, 300)))
    except Exception as exc:
        preflight["brain_to_hands_router_error"] = f"{type(exc).__name__}: {str(exc)[:500]}"
    manifest: dict[str, Any] = {
        "owner": "alisx.executor.unified_executor.UnifiedExecutor",
        "status": "OK",
        "canonical": True,
        "input_dir": str(input_dir),
        "proofs_dir": str(proofs_dir),
        "top": top,
        "execution_authority": "alisx.executor.unified_executor.UnifiedExecutor",
        "decision_authority": "alisx.decisions.decision_engine.DecisionEngine + alisx.proof.proof_router.ProofRouter",
        "legacy_nexus_executors_invoked": False,
        "task_lifecycle_invoked": True,
    }
    lifecycle = run_task_lifecycle(input_dir=input_dir, reports_dir=reports_dir, proofs_dir=proofs_dir, top=top, executor=UnifiedExecutor())
    try:
        assurance = import_module("alisx" + ".nexus.bug_class_execution_assurance").run_bug_class_execution_assurance(reports_dir=reports_dir, proofs_dir=proofs_dir)
    except Exception as exc:
        assurance = {"status": "ERROR", "reason": f"{type(exc).__name__}: {str(exc)[:500]}"}
    payload = {**manifest, "preflight": preflight, "bug_class_execution_assurance": assurance, "lifecycle_counters": lifecycle.get("counters", {}), "blocker_counts": lifecycle.get("blocker_counts", {})}
    (reports / "UNIFIED_EXECUTOR.json").write_text(json.dumps(payload, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    (reports / "UNIFIED_EXECUTOR.md").write_text(
        "# ALISX UnifiedExecutor\n\n"
        "Canonical execution authority: `alisx.executor.unified_executor.UnifiedExecutor`.\n\n"
        "This run also invoked `task_lifecycle.run_task_lifecycle`, so candidates are forced through materialization, live execution, proof routing and decision.\n",
        encoding="utf-8",
    )
    return payload

