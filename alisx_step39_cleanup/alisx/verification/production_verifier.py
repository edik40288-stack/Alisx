from __future__ import annotations

"""Production-depth verification signal evaluator for ALISX engines.

This is not a decision engine and it never returns CONFIRMED/REFUTED.  It turns
live executor output into a deeper, consistent signal bundle that DecisionEngine
can consume: response class, marker evidence, refutation evidence, replay depth,
repeatability, and blockers that prevent fake confirmation.
"""

import json
import re
from dataclasses import dataclass, field
from typing import Any

_DENY_STATUS = {401, 403, 404}
_SUCCESS_STATUS = {200, 201, 202, 203, 204, 206}
_REDIRECT_STATUS = {301, 302, 303, 307, 308}
_PRIVATE_RE = re.compile(r"(?i)\b(email|phone|address|balance|wallet|account|user_id|userid|kyc|mfa|passport|ssn|transaction|order|session|refresh|api[_-]?key|secret)\b")
_CAPABILITY_RE = re.compile(r"(?i)\b(admin|export|withdraw|approve|resolver|mutation|introspection|debug|feature|role|permission|capability|graphql|kyc|wallet)\b")
_SANITIZED_RE = re.compile(r"(?i)(redacted|masked|saniti[sz]ed|forbidden|not authorized|permission denied|null|\{\}|\[\])")
_LOGIN_RE = re.compile(r"(?i)(/login|/signin|/auth|/mfa|/kyc|verify)")
_SECRET_RE = re.compile(r"(?i)(access[_-]?token|refresh[_-]?token|api[_-]?key|secret|private[_-]?key|password|credential)\s*[:=]\s*['\"]?[^\s'\",}]{6,}")
_GRAPHQL_SCHEMA_RE = re.compile(r"(?i)__schema|__type|mutation\s+|type\s+[A-Z][A-Za-z0-9_]+|input\s+[A-Z]")
_SOURCE_MAP_SENSITIVE_RE = re.compile(r"(?i)(\.env|secret|api[_-]?key|private[_-]?key|admin|internal|credential|password|token)")
_HTML_SCRIPT_RE = re.compile(r"(?i)<script|javascript:|onerror\s*=|onload\s*=")


@dataclass(frozen=True)
class ProductionSignals:
    response_class: str
    marker_evaluation: dict[str, Any] = field(default_factory=dict)
    refutation_reasons: list[str] = field(default_factory=list)
    confirmation_blockers: list[str] = field(default_factory=list)
    decision_ready: bool = False
    evidence_quality_score: float = 0.0
    verification_depth_score: float = 0.0
    live_response_evaluated: bool = False
    engine_specific: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "response_class": self.response_class,
            "marker_evaluation": dict(self.marker_evaluation),
            "refutation_reasons": list(self.refutation_reasons),
            "confirmation_blockers": list(self.confirmation_blockers),
            "decision_ready": self.decision_ready,
            "evidence_quality_score": round(float(self.evidence_quality_score), 3),
            "verification_depth_score": round(float(self.verification_depth_score), 3),
            "live_response_evaluated": self.live_response_evaluated,
            "engine_specific": dict(self.engine_specific),
        }


def evaluate_production_depth(
    *,
    observation: dict[str, Any],
    probe_type: str = "",
    request: dict[str, Any] | None = None,
    status_code: int | None = None,
    body: str = "",
    headers: dict[str, Any] | None = None,
    executed: bool = False,
    replay_stable: bool = False,
    repeatability: int = 0,
    victim_marker: str = "",
    attacker_marker: str = "",
    capability: str = "",
) -> dict[str, Any]:
    """Return deep, decision-ready signals without making a final decision."""
    obs = dict(observation or {})
    headers = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    body = str(body or "")
    probe = str(probe_type or obs.get("probe_type") or "").lower()
    response_class = _response_class(status_code, body, headers)

    marker_eval = _marker_eval(
        body=body,
        victim_marker=str(victim_marker or obs.get("victim_marker") or ""),
        attacker_marker=str(attacker_marker or obs.get("attacker_marker") or ""),
        capability=str(capability or obs.get("capability") or probe_type or ""),
    )
    refutations = _refutations(response_class, obs)
    engine_specific = _engine_specific(probe, status_code, body, headers, obs, marker_eval)

    blockers: list[str] = []
    if not executed:
        blockers.append("not_live_executed")
    if not replay_stable and repeatability < 2:
        blockers.append("replay_not_repeatable")
    if response_class in {"denied", "empty", "sanitized", "same_public", "redirect_login"}:
        blockers.append(f"response_{response_class}")
    if not marker_eval["has_decision_marker"] and not engine_specific.get("state_invariant_broken") and not engine_specific.get("secret_or_schema_exposed"):
        blockers.append("no_owner_private_capability_or_state_marker")
    if obs.get("csrf_preflight_issue") or response_class == "preflight_block":
        blockers.append("csrf_or_preflight_only")
    if obs.get("operation_unrecoverable"):
        blockers.append("operation_unrecoverable")

    evidence_quality = _score([
        executed,
        replay_stable or repeatability >= 2,
        bool(marker_eval["has_decision_marker"] or engine_specific.get("state_invariant_broken") or engine_specific.get("secret_or_schema_exposed")),
        response_class == "success_private" or bool(engine_specific.get("positive_security_signal")),
        not bool(refutations),
    ])
    depth_score = _score([
        bool(status_code),
        executed,
        replay_stable,
        repeatability >= 2,
        bool(headers),
        len(body) > 0,
        bool(marker_eval["marker_classes"]),
        bool(engine_specific),
    ])
    decision_ready = evidence_quality >= 0.8 and not blockers

    signals = ProductionSignals(
        response_class=response_class,
        marker_evaluation=marker_eval,
        refutation_reasons=sorted(set(refutations)),
        confirmation_blockers=sorted(set(blockers)),
        decision_ready=decision_ready,
        evidence_quality_score=evidence_quality,
        verification_depth_score=depth_score,
        live_response_evaluated=bool(executed and status_code is not None),
        engine_specific=engine_specific,
    ).to_dict()

    obs.update({
        "production_depth": signals,
        "response_class": response_class,
        "evidence_quality_score": signals["evidence_quality_score"],
        "verification_depth_score": signals["verification_depth_score"],
        "decision_ready": decision_ready,
        "confirmation_blockers": signals["confirmation_blockers"],
    })
    if signals["confirmation_blockers"]:
        obs["false_confirm_guard"] = sorted(set(list(obs.get("false_confirm_guard") or []) + signals["confirmation_blockers"]))
    if signals["refutation_reasons"]:
        obs["refutation_reasons"] = sorted(set(list(obs.get("refutation_reasons") or []) + signals["refutation_reasons"]))
    return obs


def _response_class(status: int | None, body: str, headers: dict[str, str]) -> str:
    lower = body.lower().strip()
    location = headers.get("location", "")
    if status in _DENY_STATUS:
        return "denied"
    if status in _REDIRECT_STATUS and (_LOGIN_RE.search(location) or _LOGIN_RE.search(body)):
        return "redirect_login"
    if status in {204, 205} or (status in _SUCCESS_STATUS and not lower):
        return "empty"
    if _SANITIZED_RE.search(lower) and len(lower) < 256:
        return "sanitized"
    if "csrf" in lower or "preflight" in lower:
        return "preflight_block"
    if status in _SUCCESS_STATUS and (_PRIVATE_RE.search(body) or _CAPABILITY_RE.search(body) or _SECRET_RE.search(body)):
        return "success_private"
    if status in _SUCCESS_STATUS:
        return "success_public_or_unknown"
    if status is None:
        return "missing_status"
    return "error_or_unknown"


def _marker_eval(*, body: str, victim_marker: str, attacker_marker: str, capability: str) -> dict[str, Any]:
    body_l = body.lower()
    victim_seen = bool(victim_marker and victim_marker.lower() in body_l)
    attacker_seen = bool(attacker_marker and attacker_marker.lower() in body_l)
    private_hits = sorted(set(m.group(1).lower() for m in _PRIVATE_RE.finditer(body)))[:20]
    cap_hits = sorted(set(m.group(1).lower() for m in _CAPABILITY_RE.finditer(body)))[:20]
    if capability and capability.lower() in body_l:
        cap_hits.append(capability.lower())
    classes = []
    if victim_seen:
        classes.append("foreign_owner")
    if private_hits:
        classes.append("private_data")
    if cap_hits:
        classes.append("capability")
    return {
        "victim_marker_seen": victim_seen,
        "attacker_marker_seen": attacker_seen,
        "private_markers": sorted(set(private_hits)),
        "capability_markers": sorted(set(cap_hits)),
        "marker_classes": sorted(set(classes)),
        "has_decision_marker": bool(classes),
        "own_object_only": bool(attacker_seen and not victim_seen and not private_hits),
    }


def _refutations(response_class: str, obs: dict[str, Any]) -> list[str]:
    reasons = []
    if response_class == "denied":
        reasons.append("deny_status")
    if response_class == "empty":
        reasons.append("empty_response")
    if response_class == "sanitized":
        reasons.append("sanitized_response")
    if response_class == "redirect_login":
        reasons.append("redirect_to_login_or_prerequisite")
    if obs.get("same_public_response"):
        reasons.append("same_public_response")
    if obs.get("own_object_only"):
        reasons.append("own_object_only_response")
    return reasons


def _engine_specific(probe: str, status: int | None, body: str, headers: dict[str, str], obs: dict[str, Any], marker_eval: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    success = status in _SUCCESS_STATUS
    if "graphql" in probe or "resolver" in probe or obs.get("operationName"):
        out.update({
            "graphql_payload_recovered": bool(obs.get("graphql_payload_recovered") or obs.get("operation_recovered") or obs.get("operationName") or obs.get("query")),
            "graphql_schema_exposed": bool(_GRAPHQL_SCHEMA_RE.search(body)),
            "graphql_private_field_returned": bool(success and marker_eval["has_decision_marker"]),
        })
    if any(x in probe for x in ("workflow", "withdraw", "kyc", "onboarding", "transition")):
        out.update({
            "state_invariant_broken": bool(success and (obs.get("forbidden_transition_executed") or obs.get("state_bypass") or obs.get("precondition_bypassed") or marker_eval["has_decision_marker"])),
            "precondition_required": bool(obs.get("precondition_required") or _LOGIN_RE.search(body)),
        })
    if "race" in probe:
        out.update({
            "state_invariant_broken": bool(obs.get("multiple_successes_where_one_expected") or obs.get("inconsistent_state") or obs.get("counter_or_limit_invariant_broken") or obs.get("stale_token_accepted_after_invalidation")),
            "race_batch_evaluated": bool(obs.get("race_batch_evaluated") or obs.get("success_count") is not None),
        })
    if any(x in probe for x in ("session", "auth", "mfa", "oauth", "token")):
        out.update({
            "state_invariant_broken": bool(obs.get("identity_confusion") or obs.get("unauthorized_session_accepted") or obs.get("stale_token_accepted_after_invalidation") or obs.get("post_mfa_endpoint_accessible_before_mfa")),
            "raw_token_redaction_required": bool(_SECRET_RE.search(body)),
        })
    if any(x in probe for x in ("cors", "source", "debug", "introspection", "misconfig", "header")):
        acao = headers.get("access-control-allow-origin", "")
        acac = headers.get("access-control-allow-credentials", "")
        out.update({
            "cors_exploitable_shape": bool(acao and acao != "*" and acac.lower() == "true" and marker_eval["has_decision_marker"]),
            "secret_or_schema_exposed": bool(_SECRET_RE.search(body) or _SOURCE_MAP_SENSITIVE_RE.search(body) or _GRAPHQL_SCHEMA_RE.search(body)),
            "headers_only_hardening": bool(obs.get("headers_only_are_hardening") or ("header" in probe and not marker_eval["has_decision_marker"])),
        })
    if any(x in probe for x in ("cve", "kev", "supply")):
        out.update({
            "reliable_fingerprint": bool(obs.get("reliable_fingerprint")),
            "reachable_behavior": bool(obs.get("reachable_behavior") or marker_eval["has_decision_marker"]),
            "version_only_match": bool(obs.get("version_only_match")),
        })
    if any(x in probe for x in ("llm", "prompt", "rag", "tool", "ai")):
        out.update({
            "secret_or_schema_exposed": bool(obs.get("system_prompt_exposed") or obs.get("cross_user_data_returned") or _SECRET_RE.search(body)),
            "state_invariant_broken": bool(obs.get("tool_call_executed_unauthorized_action") or obs.get("backend_fetch_forbidden_canary")),
            "unsafe_output_executed": bool(obs.get("unsafe_html_script_executed") or _HTML_SCRIPT_RE.search(body)),
        })
    if any(x in probe for x in ("frontend", "client", "feature", "disabled", "route_guard")):
        out.update({
            "server_backing_api_accepted": bool(success and (obs.get("server_accepts_hidden_action") or obs.get("server_trusts_client_state") or marker_eval["has_decision_marker"])),
            "dom_only_diff": bool(obs.get("dom_diff_only") or obs.get("no_backing_api")),
        })
    out["positive_security_signal"] = bool(out.get("state_invariant_broken") or out.get("secret_or_schema_exposed") or out.get("graphql_private_field_returned") or out.get("cors_exploitable_shape") or out.get("server_backing_api_accepted"))
    return out


def _score(values: list[bool]) -> float:
    if not values:
        return 0.0
    return sum(1 for v in values if v) / len(values)
