from __future__ import annotations

"""Replay Healing Layer.

Classifies replay failures and applies bounded, auditable request repairs before a
request is replayed again.  Healing is not a vulnerability decision source: it
only returns a repaired ``ReplaySnapshot`` plus attempt history.  Execution and
final verdicts remain owned by UnifiedExecutor/ReplayFidelity/DecisionEngine.
"""

from dataclasses import dataclass, field, replace
from enum import Enum
from typing import Any, Iterable

from alisx.executor.replay_fidelity import ReplaySnapshot


class ReplayHealingStatus(str, Enum):
    SUCCESS = "SUCCESS"
    NOT_REPAIRED = "NOT_REPAIRED"
    NOOP = "NOOP"


class ReplayHealingError(str, Enum):
    MISSING_CSRF = "missing_csrf"
    EXPIRED_SESSION = "expired_session"
    MISSING_APOLLO_HEADER = "missing_apollo_header"
    WRONG_CONTENT_TYPE = "wrong_content_type"
    MISSING_GRAPHQL_HEADER = "missing_graphql_header"
    MISSING_BROWSER_STATE = "missing_browser_state"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class ReplayAttempt:
    """One classification/repair/result entry in replay healing history."""

    error: str = ""
    fix: str = ""
    result: str = ""
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        item: dict[str, Any] = {}
        if self.error:
            item["error"] = self.error
        if self.fix:
            item["fix"] = self.fix
        if self.result:
            item["result"] = self.result
        if self.details:
            item["details"] = dict(self.details)
        return item


@dataclass(frozen=True)
class ReplayHealingResult:
    status: ReplayHealingStatus
    snapshot: ReplaySnapshot
    attempts: list[ReplayAttempt]
    repaired: bool = False
    unrepaired_reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status.value,
            "repaired": self.repaired,
            "unrepaired_reason": self.unrepaired_reason,
            "attempts": [attempt.to_dict() for attempt in self.attempts],
            "snapshot": self.snapshot.to_dict(),
        }


class ReplayHealingEngine:
    """Canonical replay repair owner.

    The engine performs deterministic, low-risk repairs only: headers, content
    type, CSRF token reference restoration, and browser state references.  It
    does not mint sessions, bypass authentication, mutate state, or execute the
    repaired request.
    """

    def heal(self, request: dict[str, Any] | ReplaySnapshot, failure: Any = "", *, context: dict[str, Any] | None = None) -> ReplayHealingResult:
        snapshot = request if isinstance(request, ReplaySnapshot) else ReplaySnapshot.from_capture(request)
        ctx = dict(context or {})
        errors = self.classify_failure(failure, snapshot=snapshot, context=ctx)
        attempts: list[ReplayAttempt] = []
        healed = snapshot
        repaired = False

        if not errors:
            return ReplayHealingResult(ReplayHealingStatus.NOOP, snapshot, [ReplayAttempt(result="noop")], False)

        for error in errors:
            attempts.append(ReplayAttempt(error=error.value))
            if error == ReplayHealingError.EXPIRED_SESSION:
                attempts.append(ReplayAttempt(result="not_repaired", details={"reason": "expired_session_requires_fresh_actor_session"}))
                return ReplayHealingResult(
                    ReplayHealingStatus.NOT_REPAIRED,
                    healed,
                    attempts,
                    repaired=repaired,
                    unrepaired_reason="expired_session_requires_fresh_actor_session",
                )
            fixed = _apply_repair(healed, error, ctx)
            if fixed is healed:
                attempts.append(ReplayAttempt(result="not_repaired", details={"reason": error.value}))
                continue
            healed = fixed
            repaired = True
            attempts.append(ReplayAttempt(fix=_fix_name(error), result="success"))

        status = ReplayHealingStatus.SUCCESS if repaired else ReplayHealingStatus.NOT_REPAIRED
        reason = "" if repaired else ",".join(error.value for error in errors)
        return ReplayHealingResult(status, healed, attempts, repaired=repaired, unrepaired_reason=reason)

    def classify_failure(self, failure: Any, *, snapshot: ReplaySnapshot | None = None, context: dict[str, Any] | None = None) -> list[ReplayHealingError]:
        ctx = dict(context or {})
        text = _failure_text(failure, ctx)
        errors: list[ReplayHealingError] = []

        if any(marker in text for marker in ("csrf", "xsrf", "invalid authenticity token")):
            errors.append(ReplayHealingError.MISSING_CSRF)
        if any(marker in text for marker in ("apollo-require-preflight", "missing apollo", "apollo preflight")):
            errors.append(ReplayHealingError.MISSING_APOLLO_HEADER)
        if any(marker in text for marker in ("unsupported media type", "wrong content-type", "content type", "content-type")):
            errors.append(ReplayHealingError.WRONG_CONTENT_TYPE)
        if any(marker in text for marker in ("graphql header", "x-apollo-operation-name", "operation name required")):
            errors.append(ReplayHealingError.MISSING_GRAPHQL_HEADER)
        if any(marker in text for marker in ("storage state", "browser state", "missing browser")):
            errors.append(ReplayHealingError.MISSING_BROWSER_STATE)
        if any(marker in text for marker in ("expired session", "session expired", "unauthorized", "login required", "invalid session")):
            errors.append(ReplayHealingError.EXPIRED_SESSION)

        if snapshot is not None:
            if snapshot.graphql_query and not _has_header(snapshot.headers, "apollo-require-preflight") and _context_flag(ctx, "apollo_preflight_required"):
                errors.append(ReplayHealingError.MISSING_APOLLO_HEADER)
            if snapshot.graphql_query and not snapshot.content_type:
                errors.append(ReplayHealingError.WRONG_CONTENT_TYPE)
            if _context_flag(ctx, "csrf_required") and not snapshot.csrf:
                errors.append(ReplayHealingError.MISSING_CSRF)
            if _context_flag(ctx, "browser_state_required") and not snapshot.browser_state:
                errors.append(ReplayHealingError.MISSING_BROWSER_STATE)

        return _dedupe(errors)


# Backwards-friendly alias; the canonical owner is ReplayHealingEngine.
ReplayHealer = ReplayHealingEngine


def heal_replay(request: dict[str, Any] | ReplaySnapshot, failure: Any = "", *, context: dict[str, Any] | None = None) -> ReplayHealingResult:
    return ReplayHealingEngine().heal(request, failure, context=context)


def _apply_repair(snapshot: ReplaySnapshot, error: ReplayHealingError, context: dict[str, Any]) -> ReplaySnapshot:
    headers = dict(snapshot.headers)
    if error == ReplayHealingError.MISSING_CSRF:
        token = str(context.get("csrf") or context.get("csrf_token") or context.get("latest_csrf") or "")
        if not token:
            return snapshot
        headers[_canonical_header_name(headers, "x-csrf-token") or "x-csrf-token"] = token
        return replace(snapshot, headers=headers, csrf=token, metadata={**snapshot.metadata, "healed_csrf": True})

    if error == ReplayHealingError.MISSING_APOLLO_HEADER:
        headers[_canonical_header_name(headers, "apollo-require-preflight") or "apollo-require-preflight"] = "true"
        return replace(snapshot, headers=headers, metadata={**snapshot.metadata, "healed_apollo_preflight": True})

    if error == ReplayHealingError.WRONG_CONTENT_TYPE:
        content_type = "application/json" if snapshot.graphql_query or isinstance(snapshot.body, (dict, list)) else "application/x-www-form-urlencoded"
        headers[_canonical_header_name(headers, "content-type") or "content-type"] = content_type
        return replace(snapshot, headers=headers, content_type=content_type, metadata={**snapshot.metadata, "healed_content_type": True})

    if error == ReplayHealingError.MISSING_GRAPHQL_HEADER:
        operation = snapshot.operation_name or str(context.get("operationName") or context.get("operation_name") or "")
        if not operation:
            return snapshot
        headers[_canonical_header_name(headers, "x-apollo-operation-name") or "x-apollo-operation-name"] = operation
        return replace(snapshot, headers=headers, operation_name=operation, metadata={**snapshot.metadata, "healed_graphql_header": True})

    if error == ReplayHealingError.MISSING_BROWSER_STATE:
        browser_state = context.get("browser_state") or context.get("storage_state") or {}
        if not isinstance(browser_state, dict) or not browser_state:
            return snapshot
        return replace(snapshot, browser_state=dict(browser_state), metadata={**snapshot.metadata, "healed_browser_state": True})

    return snapshot


def _fix_name(error: ReplayHealingError) -> str:
    return {
        ReplayHealingError.MISSING_CSRF: "refresh_csrf_header",
        ReplayHealingError.MISSING_APOLLO_HEADER: "add_apollo_require_preflight",
        ReplayHealingError.WRONG_CONTENT_TYPE: "repair_content_type",
        ReplayHealingError.MISSING_GRAPHQL_HEADER: "repair_graphql_operation_header",
        ReplayHealingError.MISSING_BROWSER_STATE: "restore_browser_state",
    }.get(error, "no_safe_repair")


def _failure_text(failure: Any, context: dict[str, Any]) -> str:
    parts: list[str] = []
    if isinstance(failure, dict):
        parts.extend(str(v) for v in failure.values())
    elif isinstance(failure, Iterable) and not isinstance(failure, (str, bytes)):
        parts.extend(str(item) for item in failure)
    else:
        parts.append(str(failure or ""))
    parts.extend(str(v) for v in context.values() if isinstance(v, (str, bool)))
    return " ".join(parts).lower().replace("_", "-")


def _has_header(headers: dict[str, str], name: str) -> bool:
    wanted = name.lower()
    return any(key.lower() == wanted for key in headers)


def _canonical_header_name(headers: dict[str, str], name: str) -> str:
    wanted = name.lower()
    for key in headers:
        if key.lower() == wanted:
            return key
    return ""


def _context_flag(context: dict[str, Any], key: str) -> bool:
    value = context.get(key)
    if isinstance(value, str):
        return value.lower() in {"1", "true", "yes", "required"}
    return bool(value)


def _dedupe(errors: list[ReplayHealingError]) -> list[ReplayHealingError]:
    seen: set[ReplayHealingError] = set()
    out: list[ReplayHealingError] = []
    for error in errors:
        if error not in seen:
            seen.add(error)
            out.append(error)
    return out
