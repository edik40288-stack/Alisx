from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any

from alisx.core.decision_contract import VerificationAttempt


class RefutationReason(str, Enum):
    UNAUTHORIZED_STATUS = "unauthorized_status"
    EMPTY_RESPONSE = "empty_response"
    SANITIZED_RESPONSE = "sanitized_response"
    SAME_PUBLIC_RESPONSE = "same_public_response"
    OWN_OBJECT_ONLY = "own_object_only"
    PRECONDITION_REQUIRED = "precondition_required"
    REDIRECT_TO_AUTH_OR_KYC = "redirect_to_auth_or_kyc"


@dataclass(frozen=True)
class RefutationResult:
    refuted: bool
    reason: RefutationReason | None = None
    details: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "refuted": self.refuted,
            "reason": self.reason.value if self.reason else None,
            "details": dict(self.details or {}),
        }


class RefutationEngine:
    """Classifies hard negative outcomes.

    This engine never confirms vulnerabilities. It only answers whether the
    evidence proves the candidate did not cross a protected boundary.
    """

    def evaluate(self, attempt: VerificationAttempt | None, *, observation: dict[str, Any] | None = None) -> RefutationResult:
        if attempt is None:
            return RefutationResult(False)
        obs = _merge_observation(attempt, observation)
        status_code = _int_or_none(obs.get("status_code") or obs.get("http_status") or obs.get("response_status"))
        if status_code in {401, 403, 404}:
            return RefutationResult(True, RefutationReason.UNAUTHORIZED_STATUS, {"status_code": status_code})
        if _truthy(obs.get("same_public_response")):
            return RefutationResult(True, RefutationReason.SAME_PUBLIC_RESPONSE)
        if _truthy(obs.get("sanitized_response")) or _truthy(obs.get("sanitized")):
            return RefutationResult(True, RefutationReason.SANITIZED_RESPONSE)
        if _truthy(obs.get("empty_response")) or str(obs.get("body") or "").strip() == "" and status_code and 200 <= status_code < 300:
            return RefutationResult(True, RefutationReason.EMPTY_RESPONSE, {"status_code": status_code})
        if _truthy(obs.get("own_object_only")):
            return RefutationResult(True, RefutationReason.OWN_OBJECT_ONLY)
        if _truthy(obs.get("precondition_required")):
            return RefutationResult(True, RefutationReason.PRECONDITION_REQUIRED)
        redirect = str(obs.get("redirect_to") or obs.get("location") or "").lower()
        if _truthy(obs.get("redirect_only")) and any(marker in redirect for marker in ("login", "signin", "kyc", "verify")):
            return RefutationResult(True, RefutationReason.REDIRECT_TO_AUTH_OR_KYC, {"redirect_to": redirect})
        return RefutationResult(False)


def _merge_observation(attempt: VerificationAttempt, observation: dict[str, Any] | None) -> dict[str, Any]:
    merged: dict[str, Any] = {}
    details = attempt.details or {}
    for key in ("observation", "response", "result", "execution", "decision_signals"):
        value = details.get(key)
        if isinstance(value, dict):
            merged.update(value)
    merged.update(details)
    if observation:
        merged.update(observation)
    return merged


def _truthy(value: Any) -> bool:
    if isinstance(value, str):
        return value.strip().lower() in {"1", "true", "yes", "y", "on"}
    return bool(value)


def _int_or_none(value: Any) -> int | None:
    try:
        return int(value)
    except Exception:
        return None
