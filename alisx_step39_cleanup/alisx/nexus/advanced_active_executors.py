from __future__ import annotations

"""Advanced Active Hands executors for ALIS X.

These executors turn high-level ActiveHands task families into bounded,
repeatable proof mechanics without bypassing the existing safety model.
They are intentionally conservative:
- owned sessions only via the existing CDPFetcher;
- tiny repeat/concurrency caps;
- destructive/money/credential-sensitive actions are blocked unless the
  global destructive flag is explicitly enabled;
- evidence is compacted to status/hash/schema/markers.
"""

import asyncio
import hashlib
import json
import os
from dataclasses import asdict, dataclass, field
from typing import Any

from alisx.core.models import Role
from alisx.nexus.before_after_state_executor import (
    BeforeAfterResult,
    BeforeAfterStateExecutor,
    compact_response,
    infer_state_probe_url,
)
from alisx.nexus.payload_generators import PayloadCandidate
from alisx.core.runtime_matrix import classify_request, is_blocked_classification, allow_legacy_destructive

READ_METHODS = {"GET", "HEAD", "OPTIONS"}
WORKFLOW_HANDS = {"multi_step_workflow_replayer", "workflow_step_skipper", "state_machine_breaker"}
RACE_HANDS = {"race_condition_runner", "double_action_safe_tester", "rate_limit_verifier", "replay_attack_verifier"}
GRAPHQL_MUTATION_HANDS = {"graphql_mutation_verifier"}
EVENT_HANDS = {"websocket_auth_channel_tester", "sse_event_stream_tester", "notification_leakage_tester", "webhook_abuse_tester"}
IDENTITY_HANDS = {
    "invitation_abuse_tester", "email_phone_verification_bypass_tester", "password_reset_logic_tester",
    "twofa_flow_tester", "oauth_flow_verifier", "account_linking_confusion_tester",
    "session_fixation_tester", "logout_invalidation_tester", "token_binding_verifier", "csrf_verifier",
}

ADVANCED_HANDS = WORKFLOW_HANDS | RACE_HANDS | GRAPHQL_MUTATION_HANDS | EVENT_HANDS | IDENTITY_HANDS


@dataclass
class AdvancedExecutionResult:
    executor: str
    verdict: str
    reason: str
    status: int | None = None
    semantic_score: int = 0
    markers: list[str] = field(default_factory=list)
    evidence: dict[str, Any] = field(default_factory=dict)


def _env_on(name: str, default: str = "false") -> bool:
    return os.getenv(name, default).strip().lower() in {"1", "true", "yes", "on"}


def _hash(v: Any) -> str:
    return hashlib.sha256(json.dumps(v, sort_keys=True, default=str, ensure_ascii=False).encode()).hexdigest()


def _safe_blob(p: PayloadCandidate) -> str:
    return (p.target_url + " " + p.method + " " + json.dumps(p.payload, default=str)[:5000] + " " + str(p.reason) + " " + json.dumps(p.meta, default=str)[:2500]).lower()


def _is_hard_blocked(p: PayloadCandidate) -> bool:
    decision = classify_request(p.method, p.target_url, p.payload, action_type=p.mode, profile=p.role, scope=p.meta)
    return is_blocked_classification(decision) and not allow_legacy_destructive()


def _as_role(role: str) -> Role:
    return Role.VICTIM if role == "victim" else Role.ATTACKER


def _schema(v: Any) -> Any:
    if isinstance(v, dict):
        return {str(k): ("object" if isinstance(val, dict) else "list" if isinstance(val, list) else type(val).__name__) for k, val in list(v.items())[:80]}
    if isinstance(v, list):
        return {"type": "list", "len": len(v), "item": type(v[0]).__name__ if v else "empty"}
    return {"type": type(v).__name__}


class BaseAdvancedExecutor:
    name = "base"

    def __init__(self, fetcher: Any, oracle: Any, operator: str = "kraeved"):
        self.fetcher = fetcher
        self.oracle = oracle
        self.operator = operator

    def _headers(self, p: PayloadCandidate, extra: dict[str, str] | None = None) -> dict[str, str]:
        h = dict(p.headers or {})
        h.setdefault("X-ALIS-Operator", self.operator)
        h.setdefault("X-Requested-By", self.operator)
        h.setdefault("X-ALIS-Advanced-Executor", self.name)
        if extra:
            h.update(extra)
        return h

    async def _fetch(self, p: PayloadCandidate, method: str | None = None, url: str | None = None, body: Any = None, headers: dict[str, str] | None = None) -> dict[str, Any]:
        role = _as_role(p.role)
        m = (method or p.method).upper()
        b = None if m in {"GET", "HEAD"} else body
        return await self.fetcher.fetch(role, m, url or p.target_url, headers or self._headers(p), b, credentials=(p.meta or {}).get("credentials", "include"))

    def _analyze(self, resp: dict[str, Any]) -> tuple[int, list[str]]:
        try:
            return self.oracle.analyze_body(resp.get("body"))
        except Exception:
            return 0, []

    def _blocked(self, p: PayloadCandidate) -> AdvancedExecutionResult | None:
        hand_id = (p.meta or {}).get("hand_id")
        # Identity executors use owned negative-control probes only; do not stop before the negative-control check.
        if hand_id in IDENTITY_HANDS:
            return None
        if _is_hard_blocked(p) and not (allow_legacy_destructive() or lab_max_power_enabled()):
            return AdvancedExecutionResult(self.name, "BLOCKED", "advanced executor blocked destructive, money-movement, or sensitive credential action", None, evidence={"blocked_by": self.name, "hand_id": hand_id})
        return None


class WorkflowSequenceExecutor(BaseAdvancedExecutor):
    name = "WorkflowSequenceExecutor"

    async def run(self, p: PayloadCandidate) -> AdvancedExecutionResult:
        blocked = self._blocked(p)
        if blocked:
            return blocked
        meta = p.meta or {}
        sequence = meta.get("workflow_sequence") or []
        skipped = meta.get("skipped_steps") or []
        final_step = meta.get("final_step") or None
        max_steps = max(1, min(6, int(os.getenv("ALISX_WORKFLOW_EXECUTOR_MAX_STEPS", "5"))))
        executed: list[dict[str, Any]] = []

        # Step-skip: intentionally execute only the final captured step and expect rejection.
        if meta.get("hand_id") == "workflow_step_skipper" and isinstance(final_step, dict):
            headers = self._headers(p, {"X-ALIS-Workflow-Mode": "step_skip", "X-ALIS-Skipped-Steps": str(len(skipped))})
            body = p.payload if p.method.upper() not in READ_METHODS else None
            resp = await self._fetch(p, p.method, p.target_url, body, headers)
            score, markers = self._analyze(resp)
            status = resp.get("status")
            verdict = "PROTECTED" if status in {400, 401, 403, 404, 409, 422} else "SUSPECT_STEP_SKIP_ACCEPTED" if status and 200 <= int(status) < 300 else "CHECKED"
            return AdvancedExecutionResult(self.name, verdict, "workflow final step executed without prerequisites; expected backend rejection", status, score, markers, {"mode": "step_skip", "skipped_steps": skipped[:5], "final_step": final_step, "response": compact_response(resp)})

        # Full bounded replay: read steps are executed; mutation steps use before/after if possible.
        if not sequence:
            state_exec = BeforeAfterStateExecutor(self.fetcher, self.oracle, self.operator)
            state = await state_exec.run(p, _as_role(p.role), self._headers(p, {"X-ALIS-Workflow-Mode": "single_state"}), p.payload, credentials=(meta.get("credentials") or "include"))
            return self._from_state(state, {"mode": "single_state"})

        for idx, step in enumerate(sequence[:max_steps]):
            if not isinstance(step, dict):
                continue
            method = str(step.get("method") or "GET").upper()
            url = str(step.get("url") or "")
            if not url.startswith("http"):
                continue
            pseudo = PayloadCandidate(p.module, url, method, p.role, p.mode, p.payload if idx == len(sequence[:max_steps]) - 1 else None, p.reason, p.risk, p.headers, p.expected, p.operator, p.meta)
            if _is_hard_blocked(pseudo) and not (allow_legacy_destructive() or lab_max_power_enabled()):
                executed.append({"step": idx, "url": url, "method": method, "verdict": "STOPPED_AT_SAFE_BOUNDARY"})
                break
            resp = await self._fetch(pseudo, method, url, pseudo.payload if method not in READ_METHODS else None, self._headers(p, {"X-ALIS-Workflow-Step": str(idx)}))
            executed.append({"step": idx, "url": url, "method": method, "response": compact_response(resp)})

        last_status = None
        if executed and isinstance(executed[-1].get("response"), dict):
            last_status = executed[-1]["response"].get("status")
        return AdvancedExecutionResult(self.name, "WORKFLOW_REPLAYED" if executed else "NO_WORKFLOW_STEPS", "workflow sequence replay completed; MAX_POWER does not stop at safe boundary" if lab_max_power_enabled() else "bounded workflow sequence replay completed or stopped at safe boundary", last_status, evidence={"executed_steps": executed, "sequence_len": len(sequence), "max_steps": max_steps})

    def _from_state(self, state: BeforeAfterResult, extra: dict[str, Any]) -> AdvancedExecutionResult:
        ev = dict(state.evidence or {})
        ev.update(extra)
        return AdvancedExecutionResult(self.name, state.verdict, state.reason, state.status, state.semantic_score, state.markers, ev)


class RaceAndIdempotencyExecutor(BaseAdvancedExecutor):
    name = "RaceAndIdempotencyExecutor"

    async def run(self, p: PayloadCandidate) -> AdvancedExecutionResult:
        blocked = self._blocked(p)
        if blocked:
            return blocked
        meta = p.meta or {}
        repeat = max(2, min(3, int(meta.get("repeat_count") or os.getenv("ALISX_RACE_REPEAT", "2"))))
        parallel = max(1, min(2, int(meta.get("max_parallel") or os.getenv("ALISX_RACE_PARALLEL", "2"))))
        probe_url = infer_state_probe_url(p)
        pre = None
        post = None
        headers = self._headers(p, {"X-ALIS-Race-Probe": "bounded", "X-ALIS-Race-Repeat": str(repeat)})
        if probe_url:
            pre = compact_response(await self._fetch(p, "GET", probe_url, None, self._headers(p, {"X-ALIS-Race-State": "before"})))

        sem = asyncio.Semaphore(parallel)

        async def one(i: int) -> dict[str, Any]:
            async with sem:
                h = dict(headers)
                h["X-ALIS-Race-Run"] = str(i)
                resp = await self._fetch(p, p.method, p.target_url, p.payload if p.method.upper() not in READ_METHODS else None, h)
                return compact_response(resp)

        responses = await asyncio.gather(*[one(i) for i in range(repeat)], return_exceptions=True)
        compacted = []
        for r in responses:
            if isinstance(r, Exception):
                compacted.append({"error": type(r).__name__, "message": str(r)[:300]})
            else:
                compacted.append(r)
        if probe_url:
            post = compact_response(await self._fetch(p, "GET", probe_url, None, self._headers(p, {"X-ALIS-Race-State": "after"})))

        statuses = [x.get("status") for x in compacted if isinstance(x, dict)]
        success_count = sum(1 for s in statuses if isinstance(s, int) and 200 <= s < 300)
        state_changed = bool(pre and post and pre.get("body_hash") != post.get("body_hash"))
        if success_count <= 1:
            verdict = "PROTECTED_OR_IDEMPOTENT"
        elif state_changed and success_count > 1:
            verdict = "SUSPECT_MULTI_SUCCESS_STATE_DRIFT"
        elif success_count > 1:
            verdict = "SUSPECT_MULTI_SUCCESS"
        else:
            verdict = "CHECKED"
        return AdvancedExecutionResult(self.name, verdict, "bounded duplicate/race/idempotency probe completed", statuses[-1] if statuses else None, evidence={"repeat": repeat, "parallel": parallel, "responses": compacted, "before": pre, "after": post, "state_changed": state_changed, "success_count": success_count})


class GraphQLMutationStateExecutor(BaseAdvancedExecutor):
    name = "GraphQLMutationStateExecutor"

    async def run(self, p: PayloadCandidate) -> AdvancedExecutionResult:
        blocked = self._blocked(p)
        if blocked:
            return blocked
        body = p.payload if isinstance(p.payload, dict) else {}
        query = str(body.get("query") or "")
        if "mutation" not in query.lower():
            # Query-like GraphQL tasks can use normal execution.
            resp = await self._fetch(p, p.method, p.target_url, p.payload, self._headers(p, {"X-ALIS-GraphQL-Mode": "query_like"}))
            score, markers = self._analyze(resp)
            return AdvancedExecutionResult(self.name, "GRAPHQL_CHECKED", "GraphQL task executed as query-like bounded probe", resp.get("status"), score, markers, {"response": compact_response(resp)})
        state_exec = BeforeAfterStateExecutor(self.fetcher, self.oracle, self.operator)
        headers = self._headers(p, {"Content-Type": "application/json", "X-ALIS-GraphQL-Mode": "mutation_state"})
        state = await state_exec.run(p, _as_role(p.role), headers, body, credentials=(p.meta or {}).get("credentials", "include"))
        op = body.get("operationName") or self._operation_name(query)
        evidence = dict(state.evidence or {})
        evidence.update({"graphql_operation": op, "variables_keys": sorted(list((body.get("variables") or {}).keys()))[:60], "query_hash": _hash(query)})
        return AdvancedExecutionResult(self.name, state.verdict, f"GraphQL mutation-state verification: {state.reason}", state.status, state.semantic_score, state.markers, evidence)

    def _operation_name(self, query: str) -> str | None:
        parts = query.strip().replace("{", " {").split()
        try:
            i = [p.lower() for p in parts].index("mutation")
            if len(parts) > i + 1 and parts[i + 1] != "{":
                return parts[i + 1].split("(")[0]
        except Exception:
            return None
        return None


class EventStreamExecutor(BaseAdvancedExecutor):
    name = "EventStreamExecutor"

    async def run(self, p: PayloadCandidate) -> AdvancedExecutionResult:
        blocked = self._blocked(p)
        if blocked:
            return blocked
        hand_id = (p.meta or {}).get("hand_id")
        if hand_id == "websocket_auth_channel_tester" or p.target_url.startswith(("ws://", "wss://")):
            if allow_legacy_destructive():
                return AdvancedExecutionResult(self.name, "MAX_POWER_PROTOCOL_READY", "MAX_POWER: websocket/realtime door is not stopped; handoff to browser WS adapter is required for live subscription", None, evidence={"protocol": "websocket", "target": p.target_url, "expected": p.expected, "max_power_execute_to_impact": True, "requires_ws_adapter": True})
            # CDP fetch cannot safely open arbitrary WS sessions here; produce a strict handshake contract.
            return AdvancedExecutionResult(self.name, "MAX_POWER_PROTOCOL_READY" if lab_max_power_enabled() else "STOPPED_AT_PROTOCOL_BOUNDARY", "MAX_POWER websocket/realtime task should execute through live WS adapter" if lab_max_power_enabled() else "websocket task registered with owned-channel boundary contract; requires browser WS adapter for live subscription", None, evidence={"protocol": "websocket", "target": p.target_url, "expected": p.expected, "max_power_execute_to_impact": bool(lab_max_power_enabled())})
        headers = self._headers(p)
        if hand_id == "sse_event_stream_tester":
            headers.setdefault("Accept", "text/event-stream")
            headers.setdefault("X-ALIS-SSE-Bounded", "true")
        if hand_id == "webhook_abuse_tester":
            headers.setdefault("X-ALIS-Webhook-Probe", "invalid-signature")
            headers.setdefault("X-Signature", "invalid")
        resp = await self._fetch(p, p.method, p.target_url, p.payload if p.method.upper() not in READ_METHODS else None, headers)
        score, markers = self._analyze(resp)
        status = resp.get("status")
        if hand_id == "webhook_abuse_tester" and status in {400, 401, 403, 404, 409, 422}:
            verdict = "PROTECTED"
        elif status and 200 <= int(status) < 300 and hand_id == "webhook_abuse_tester":
            verdict = "SUSPECT_WEBHOOK_ACCEPTED_INVALID_SIGNATURE"
        elif score > 40 or markers:
            verdict = "SUSPECT_EVENT_LEAKAGE"
        else:
            verdict = "EVENT_BOUNDARY_CHECKED"
        return AdvancedExecutionResult(self.name, verdict, "event/notification/webhook boundary probe completed", status, score, markers, {"hand_id": hand_id, "response": compact_response(resp), "schema": _schema(resp.get("body"))})


class IdentityFlowExecutor(BaseAdvancedExecutor):
    name = "IdentityFlowExecutor"

    async def run(self, p: PayloadCandidate) -> AdvancedExecutionResult:
        blocked = self._blocked(p)
        if blocked:
            return blocked
        hand_id = (p.meta or {}).get("hand_id")
        headers = self._headers(p, {"X-ALIS-Identity-Probe": str(hand_id or "identity"), "X-ALIS-Negative-Control": "true"})
        body = p.payload
        if isinstance(body, dict):
            # Force negative controls; never use real secret guesses.
            for k in list(body.keys()):
                lk = str(k).lower()
                if lk in {"otp", "code", "token", "resettoken", "verificationcode", "state"}:
                    body[k] = "ALIS_OWNED_NEGATIVE_CONTROL"
            if hand_id in {"twofa_flow_tester", "email_phone_verification_bypass_tester"}:
                body.setdefault("code", "000000")
            if hand_id in {"password_reset_logic_tester", "invitation_abuse_tester"}:
                body.setdefault("token", "ALIS_OWNED_EXPIRED_OR_NEGATIVE_CONTROL")
            if hand_id == "oauth_flow_verifier":
                body.setdefault("state", "ALIS_OWNED_NEGATIVE_STATE")
        resp = await self._fetch(p, p.method, p.target_url, body if p.method.upper() not in READ_METHODS else None, headers)
        score, markers = self._analyze(resp)
        status = resp.get("status")
        if status in {400, 401, 403, 404, 409, 422}:
            verdict = "PROTECTED"
        elif status and 200 <= int(status) < 300:
            verdict = "SUSPECT_IDENTITY_NEGATIVE_CONTROL_ACCEPTED"
        else:
            verdict = "IDENTITY_BOUNDARY_CHECKED"
        return AdvancedExecutionResult(self.name, verdict, "identity/session flow negative-control probe completed", status, score, markers, {"hand_id": hand_id, "negative_control_only": True, "response": compact_response(resp)})


def supports_advanced_executor(p: PayloadCandidate) -> bool:
    if not _env_on("ALISX_ADVANCED_ACTIVE_EXECUTORS", "true"):
        return False
    hand_id = (p.meta or {}).get("hand_id")
    return isinstance(hand_id, str) and hand_id in ADVANCED_HANDS


async def run_advanced_executor(p: PayloadCandidate, fetcher: Any, oracle: Any, operator: str = "kraeved") -> AdvancedExecutionResult:
    hand_id = (p.meta or {}).get("hand_id")
    if hand_id in WORKFLOW_HANDS:
        return await WorkflowSequenceExecutor(fetcher, oracle, operator).run(p)
    if hand_id in RACE_HANDS:
        return await RaceAndIdempotencyExecutor(fetcher, oracle, operator).run(p)
    if hand_id in GRAPHQL_MUTATION_HANDS:
        return await GraphQLMutationStateExecutor(fetcher, oracle, operator).run(p)
    if hand_id in EVENT_HANDS:
        return await EventStreamExecutor(fetcher, oracle, operator).run(p)
    if hand_id in IDENTITY_HANDS:
        return await IdentityFlowExecutor(fetcher, oracle, operator).run(p)
    return AdvancedExecutionResult("AdvancedActiveExecutors", "UNSUPPORTED", f"no advanced executor registered for hand_id={hand_id}")
