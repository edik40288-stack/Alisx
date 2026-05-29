from __future__ import annotations

"""Canonical split between reasoning artifacts and executable requests.

Reasoning outputs such as report://, state://, capability names or symbolic
GraphQL operation labels are useful for planning, but they must never be sent to
HTTP/browser/WS executors.  This module is intentionally small and dependency
free so every queue/runner can apply the same contract.
"""

from dataclasses import dataclass, asdict
from typing import Any
from urllib.parse import urlsplit

ACTIVE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
EXECUTABLE_SCHEMES = {"http", "https", "ws", "wss"}
REASONING_SCHEMES = {
    "report", "state", "capability", "proof", "semantic", "direction", "wallet", "invoice", "graphql.operation"
}
SYMBOLIC_TARGETS = {
    "graphql.operation", "wallet.withdraw", "invoice_paid", "invoice_refund",
    "invoice_reopen", "invoice_review", "invoice_draft", "withdraw_visible",
    "kyc_pending", "pre_kyc", "kyc_verified_or_unknown", "wallet_visible",
}


@dataclass(frozen=True)
class ExecutableClassification:
    executable: bool
    reasoning_artifact: bool
    concrete_url: bool
    scheme: str
    reason: str
    needs_body: bool = False
    has_body: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def get_url(item: Any) -> str:
    if isinstance(item, dict):
        raw = item.get("target_url") or item.get("url") or item.get("endpoint") or item.get("target") or item.get("route") or ""
    else:
        raw = getattr(item, "target_url", None) or getattr(item, "url", None) or getattr(item, "endpoint", None) or getattr(item, "target", None) or ""
    raw = str(raw or "").strip()
    parts = raw.split(None, 1)
    if len(parts) == 2 and parts[0].upper() in {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}:
        raw = parts[1].strip()
    return raw


def get_method(item: Any) -> str:
    if isinstance(item, dict):
        raw = item.get("method") or item.get("http_method") or ""
        if not raw:
            target = str(item.get("target") or item.get("endpoint") or "")
            parts = target.split(None, 1)
            if len(parts) == 2 and parts[0].upper() in {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}:
                raw = parts[0]
    else:
        raw = getattr(item, "method", "")
    return str(raw or "GET").upper()


def get_body(item: Any) -> Any:
    if not isinstance(item, dict):
        return getattr(item, "payload", None) or getattr(item, "body", None) or getattr(item, "json", None)
    for key in ("payload", "body", "json", "data"):
        if item.get(key) not in (None, "", {}, []):
            return item.get(key)
    req = item.get("request") if isinstance(item.get("request"), dict) else {}
    for key in ("payload", "body", "json", "data"):
        if req.get(key) not in (None, "", {}, []):
            return req.get(key)
    return None


def is_reasoning_artifact_url(url: str) -> bool:
    raw = str(url or "").strip().lower()
    if not raw:
        return False
    if raw in SYMBOLIC_TARGETS:
        return True
    if "://" in raw:
        scheme = raw.split("://", 1)[0]
        return scheme in REASONING_SCHEMES and scheme not in EXECUTABLE_SCHEMES
    # Symbolic labels such as invoice_paid or wallet.withdraw are not URLs.
    if "/" not in raw and "." in raw and not raw.startswith(("http", "ws")):
        return True
    return raw.startswith(("report://", "state://", "capability://", "proof://", "semantic://", "direction://"))


def classify_executable(item: Any, *, require_body_for_state_change: bool = True) -> ExecutableClassification:
    url = get_url(item)
    method = get_method(item)
    body = get_body(item)
    has_body = body not in (None, "", {}, [])
    needs_body = method in ACTIVE_METHODS
    if is_reasoning_artifact_url(url):
        return ExecutableClassification(False, True, False, "", "reasoning_artifact", needs_body, has_body)
    if not url:
        return ExecutableClassification(False, False, False, "", "missing_url", needs_body, has_body)
    try:
        scheme = urlsplit(url).scheme.lower()
    except Exception:
        scheme = ""
    if scheme not in EXECUTABLE_SCHEMES:
        return ExecutableClassification(False, False, False, scheme, "scheme_missing_or_non_executable", needs_body, has_body)
    if require_body_for_state_change and needs_body and not has_body:
        return ExecutableClassification(False, False, True, scheme, "missing_body_for_stateful_method", needs_body, has_body)
    return ExecutableClassification(True, False, True, scheme, "executable_request", needs_body, has_body)


def executable_meta(item: Any) -> dict[str, Any]:
    return classify_executable(item).to_dict()
