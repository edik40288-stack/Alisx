from __future__ import annotations

"""Production-depth signal extraction for verifier engines.

This module is intentionally engine-neutral.  Engines still own probe planning
and UnifiedExecutor still owns execution; this layer turns execution output into
consistent decision-ready signals so engines are not only scaffolds.
"""

import json
import re
from dataclasses import dataclass, field
from typing import Any

from alisx.verification.production_verifier import evaluate_production_depth

_PRIVATE_RE = re.compile(r"(?i)\b(email|phone|address|balance|wallet|account_id|accountId|user_id|userId|kyc|ssn|passport|api[_-]?key|secret|token|transaction|refresh_token|access_token)\b")
_SANITIZED_RE = re.compile(r"(?i)(redacted|masked|saniti[sz]ed|forbidden|not authorized|permission denied)")
_PUBLIC_RE = re.compile(r"(?i)(public|marketing|news|static|cdn|asset|favicon|robots|sitemap)")
_CAPABILITY_RE = re.compile(r"(?i)\b(admin|export|withdraw|wallet|kyc|mfa|approve|graphql|resolver|mutation|feature|capability|role|permission|debug|introspection|source map)\b")
_REDIRECT_LOGIN_RE = re.compile(r"(?i)(/login|/signin|/auth|/kyc|/mfa|verify)")
_SECRET_VALUE_RE = re.compile(r"(?i)(token|secret|api[_-]?key|authorization|password|credential)(\s*[:=]\s*)([^\s\"']{4,})")
_BEARER_RE = re.compile(r"(?i)bearer\s+[a-z0-9._~+/=-]{8,}")


@dataclass(frozen=True)
class ResponseEnvelope:
    status_code: int | None = None
    body: str = ""
    headers: dict[str, str] = field(default_factory=dict)
    repeatability: int = 1
    adapter_success: bool = True
    adapter_reason: str = ""


def response_envelope(*, execution: Any = None, request: dict[str, Any] | None = None) -> ResponseEnvelope:
    request = request or {}
    output = getattr(execution, "output", {}) if execution is not None else {}
    if not isinstance(output, dict):
        output = {}
    adapter = output.get("adapter_result") if isinstance(output.get("adapter_result"), dict) else {}
    headers = _headers(adapter) or _headers(output) or _headers(request)
    body = _first_text(
        adapter.get("body"), adapter.get("response_body"), adapter.get("text"),
        output.get("body"), output.get("response_body"), output.get("text"),
        request.get("response_body"), request.get("body"), request.get("text"),
    )
    status = _first_int(
        adapter.get("status_code"), adapter.get("response_status"), adapter.get("status"),
        output.get("status_code"), output.get("response_status"), output.get("status"),
        request.get("status_code"), request.get("response_status"), request.get("status"),
    )
    repeat = _first_int(adapter.get("repeatability"), output.get("repeatability"), request.get("repeatability"), request.get("repeatability_count")) or 1
    success = adapter.get("success", output.get("success", True))
    return ResponseEnvelope(
        status_code=status,
        body=body,
        headers=headers,
        repeatability=max(0, int(repeat)),
        adapter_success=bool(success),
        adapter_reason=str(adapter.get("reason") or output.get("reason") or ""),
    )


def enrich_decision_signals(
    observation: dict[str, Any],
    *,
    probe_type: str = "",
    request: dict[str, Any] | None = None,
    execution: Any = None,
    victim_marker: str | None = None,
    attacker_marker: str | None = None,
    capability: str | None = None,
    expected_policy: str = "deny_or_sanitize",
) -> dict[str, Any]:
    """Normalize deep verification signals for DecisionEngine.

    The returned dictionary preserves existing engine-specific fields and adds a
    consistent signal vocabulary: marker classes, refutation hints, confidence
    blockers, replay/repeatability data, and false-confirm guards.
    """
    obs = dict(observation or {})
    req = request or {}
    env = response_envelope(execution=execution, request=req)
    body = _redact_sensitive_text(str(obs.get("body") if obs.get("body") is not None else env.body))
    status = _first_int(obs.get("status_code"), obs.get("http_status"), env.status_code)
    headers = env.headers
    executed = bool(getattr(execution, "executed_check", False))
    execution_status = str(getattr(getattr(execution, "status", None), "value", getattr(execution, "status", "")))
    replay = getattr(execution, "replay", None)
    replay_stable = bool(getattr(replay, "passed_quality_gate", False)) if replay is not None else bool(env.repeatability >= 2)

    victim_marker = str(victim_marker or obs.get("victim_marker") or req.get("victim_marker") or req.get("owner_id") or "")
    attacker_marker = str(attacker_marker or obs.get("attacker_marker") or req.get("attacker_marker") or "")
    capability = str(capability or obs.get("capability") or req.get("capability") or "")

    private_markers = sorted(set([str(x).lower() for x in obs.get("private_markers", []) if x] + _private_markers(body)))
    capability_markers = sorted(set([str(x).lower() for x in obs.get("capability_markers", []) if x] + _capability_markers(body, capability, probe_type)))
    victim_seen = bool(victim_marker and victim_marker in body)
    attacker_seen = bool(attacker_marker and attacker_marker in body)

    denied = status in {401, 403, 404}
    empty = bool(status in {200, 204} and not body.strip())
    sanitized = bool(_SANITIZED_RE.search(body) or body.strip().lower() in {"{}", "[]", "null", ""})
    redirect_only = bool(status and 300 <= status < 400 and _REDIRECT_LOGIN_RE.search(str(headers.get("location") or req.get("location") or body)))
    same_public = bool(obs.get("same_public_response") or (_PUBLIC_RE.search(str(req.get("url") or req.get("endpoint") or "")) and not private_markers and not victim_seen))
    csrf_issue = bool(obs.get("csrf_preflight_issue") or "preflight" in env.adapter_reason.lower() or "csrf" in env.adapter_reason.lower())
    unrecoverable = bool(obs.get("operation_unrecoverable") or (not env.adapter_success and not denied and not csrf_issue))

    actual_unauthorized = bool(obs.get("actual_unauthorized_access"))
    actual_unauthorized = actual_unauthorized or bool(executed and status and 200 <= status < 300 and (victim_seen or private_markers or capability_markers) and not sanitized and not same_public)

    obs.update({
        "expected_deny": bool(obs.get("expected_deny", expected_policy in {"deny", "deny_or_sanitize", "sanitize", "block"})),
        "status_code": status,
        "body": body,
        "headers_observed": bool(headers),
        "executed_via_unified_executor": executed,
        "execution_status": execution_status,
        "replay_stable": replay_stable,
        "repeatability": int(obs.get("repeatability") or env.repeatability or (2 if replay_stable and executed else 1 if executed else 0)),
        "private_markers": private_markers,
        "capability_markers": capability_markers,
        "owner_marker_observed": bool(obs.get("owner_marker_observed") or victim_seen),
        "private_marker_observed": bool(obs.get("private_marker_observed") or private_markers),
        "capability_marker_observed": bool(obs.get("capability_marker_observed") or capability_markers),
        "foreign_owner_marker_visible": bool(obs.get("foreign_owner_marker_visible") or victim_seen),
        "own_object_only": bool(obs.get("own_object_only") or (attacker_seen and not victim_seen and not private_markers)),
        "actual_unauthorized_access": actual_unauthorized,
        "capability_bypass": bool(obs.get("capability_bypass") or (actual_unauthorized and capability_markers)),
        "denied_status": denied,
        "empty_response": bool(obs.get("empty_response") or empty),
        "sanitized_response": bool(obs.get("sanitized_response") or sanitized),
        "redirect_only": bool(obs.get("redirect_only") or redirect_only),
        "same_public_response": same_public,
        "csrf_preflight_issue": csrf_issue,
        "operation_unrecoverable": unrecoverable,
        "missing_owner_marker": bool(obs.get("missing_owner_marker") or (actual_unauthorized and not (victim_seen or private_markers or capability_markers))),
        "false_confirm_guard": _false_confirm_guard(obs, actual_unauthorized, private_markers, capability_markers, victim_seen, denied, empty, sanitized, same_public),
        "refutation_reasons": _refutation_reasons(denied, empty, sanitized, same_public, redirect_only, obs),
        "verification_depth": {
            "marker_classes": [x for x, ok in {
                "owner": victim_seen,
                "private": bool(private_markers),
                "capability": bool(capability_markers),
            }.items() if ok],
            "status_code": status,
            "repeatability": int(obs.get("repeatability") or env.repeatability or 0),
            "replay_stable": replay_stable,
            "same_public_response": same_public,
            "csrf_preflight_issue": csrf_issue,
        },
    })

    obs = evaluate_production_depth(
        observation=obs,
        probe_type=probe_type,
        request=req,
        status_code=status,
        body=body,
        headers=headers,
        executed=executed,
        replay_stable=replay_stable,
        repeatability=int(obs.get("repeatability") or env.repeatability or (2 if replay_stable and executed else 1 if executed else 0)),
        victim_marker=victim_marker,
        attacker_marker=attacker_marker,
        capability=capability,
    )
    return obs


def _false_confirm_guard(obs: dict[str, Any], unauthorized: bool, private_markers: list[str], capability_markers: list[str], victim_seen: bool, denied: bool, empty: bool, sanitized: bool, same_public: bool) -> list[str]:
    guard: list[str] = []
    if denied:
        guard.append("denied_status")
    if empty:
        guard.append("empty_response")
    if sanitized:
        guard.append("sanitized_response")
    if same_public:
        guard.append("same_public_response")
    if unauthorized and not (private_markers or capability_markers or victim_seen):
        guard.append("missing_owner_private_or_capability_marker")
    if int(obs.get("repeatability") or 0) == 1:
        guard.append("single_replay_only")
    return sorted(set(guard))


def _refutation_reasons(denied: bool, empty: bool, sanitized: bool, same_public: bool, redirect_only: bool, obs: dict[str, Any]) -> list[str]:
    reasons: list[str] = []
    if denied:
        reasons.append("unauthorized_status")
    if empty:
        reasons.append("empty_response")
    if sanitized:
        reasons.append("sanitized_response")
    if same_public:
        reasons.append("same_public_response")
    if obs.get("own_object_only"):
        reasons.append("own_object_only_response")
    if obs.get("precondition_required"):
        reasons.append("precondition_required")
    if redirect_only:
        reasons.append("redirect_to_auth_or_prerequisite")
    return reasons


def _headers(value: dict[str, Any] | None) -> dict[str, str]:
    if not isinstance(value, dict):
        return {}
    raw = value.get("headers") or value.get("response_headers") or {}
    if not isinstance(raw, dict):
        return {}
    return {str(k).lower(): str(v) for k, v in raw.items()}


def _private_markers(text: str) -> list[str]:
    return sorted(set(m.group(1).lower() for m in _PRIVATE_RE.finditer(text or "")))


def _capability_markers(text: str, capability: str, probe_type: str) -> list[str]:
    markers = set(m.group(1).lower() for m in _CAPABILITY_RE.finditer(text or ""))
    if capability:
        markers.add(str(capability).lower())
    if probe_type:
        low = str(probe_type).lower()
        if any(x in low for x in ("admin", "workflow", "graphql", "resolver", "mutation", "mfa", "role", "capability")):
            markers.add(low)
    return sorted(markers)


def _first_text(*values: Any) -> str:
    for value in values:
        if value is None:
            continue
        if isinstance(value, (dict, list)):
            return json.dumps(value, sort_keys=True, ensure_ascii=False, default=str)
        text = str(value)
        if text:
            return text
    return ""


def _first_int(*values: Any) -> int | None:
    for value in values:
        try:
            if value is not None and str(value) != "":
                return int(value)
        except Exception:
            continue
    return None


def _redact_sensitive_text(text: str) -> str:
    text = _BEARER_RE.sub("Bearer <redacted_token>", str(text or ""))
    return _SECRET_VALUE_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}<redacted_token>", text)
