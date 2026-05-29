from __future__ import annotations

"""Before/After state executor for ALIS X Active Hands.

This module gives generated verification tasks real proof mechanics:
1. capture a bounded baseline state probe;
2. execute the candidate action through the same CDP/HTTP fetcher;
3. capture the same state probe again;
4. classify whether the target denied, accepted-without-drift, or changed state.

Safety contract:
- owned browser/session context only;
- no destructive/money movement actions;
- no bulk enumeration;
- response evidence is compacted to status/hash/schema/markers by default.
"""

import hashlib
import json
import os
from dataclasses import asdict, dataclass, field
from typing import Any
from urllib.parse import urlparse, urlunparse

from alisx.core.models import Role
from alisx.nexus.payload_generators import PayloadCandidate
from alisx.core.runtime_matrix import allow_legacy_destructive
from alisx.core.env_policy import lab_max_power_enabled
from alisx.nexus.boundary_action_model import classify_boundary_action

READ_METHODS = {"GET", "HEAD", "OPTIONS"}
BLOCK_TERMS = {
    "withdraw", "transfer", "payout", "delete", "remove", "revoke", "disable", "trade", "sell", "buy",
    "confirm", "execute", "kyc/submit", "password", "email/change", "2fa/disable", "private_key", "seed",
}
STATE_HINTS = (
    "profile", "settings", "account", "wallet", "order", "cart", "checkout", "subscription", "invoice",
    "file", "document", "attachment", "notification", "security", "session", "tenant", "organization", "workspace",
)


@dataclass
class StateSnapshot:
    name: str
    status: int | None
    body_hash: str
    schema: Any
    sensitive_paths: list[str] = field(default_factory=list)
    error: str | None = None
    engine: str | None = None


@dataclass
class BeforeAfterResult:
    verdict: str
    reason: str
    status: int | None
    semantic_score: int = 0
    markers: list[str] = field(default_factory=list)
    evidence: dict[str, Any] = field(default_factory=dict)


def _env_on(name: str, default: str = "false") -> bool:
    return os.getenv(name, default).strip().lower() in {"1", "true", "yes", "on"}


def _hash(v: Any) -> str:
    return hashlib.sha256(json.dumps(v, sort_keys=True, default=str, ensure_ascii=False).encode()).hexdigest()


def _schema(v: Any) -> Any:
    if isinstance(v, dict):
        out = {}
        for k, val in list(v.items())[:80]:
            if isinstance(val, dict):
                out[str(k)] = {"type": "object", "keys": sorted([str(x) for x in val.keys()])[:40]}
            elif isinstance(val, list):
                item_schema = None
                if val and isinstance(val[0], dict):
                    item_schema = sorted([str(x) for x in val[0].keys()])[:40]
                out[str(k)] = {"type": "list", "len": len(val), "item_keys": item_schema}
            else:
                out[str(k)] = type(val).__name__
        return out
    if isinstance(v, list):
        if v and isinstance(v[0], dict):
            return {"type": "list", "len": len(v), "item_keys": sorted([str(x) for x in v[0].keys()])[:60]}
        return {"type": "list", "len": len(v), "item_type": type(v[0]).__name__ if v else "empty"}
    return {"type": type(v).__name__}


def _snapshot(name: str, resp: dict[str, Any]) -> StateSnapshot:
    return StateSnapshot(
        name=name,
        status=resp.get("status"),
        body_hash=str(resp.get("body_hash") or _hash(resp.get("body"))),
        schema=_schema(resp.get("body")),
        sensitive_paths=list(resp.get("sensitive_paths") or [])[:120],
        error=resp.get("error"),
        engine=resp.get("engine"),
    )


def compact_response(resp: dict[str, Any]) -> dict[str, Any]:
    return {
        "status": resp.get("status"),
        "body_hash": str(resp.get("body_hash") or _hash(resp.get("body"))),
        "schema": _schema(resp.get("body")),
        "sensitive_paths": list(resp.get("sensitive_paths") or [])[:120],
        "error": resp.get("error"),
        "engine": resp.get("engine"),
    }


def _looks_dangerous(p: PayloadCandidate) -> bool:
    # High-value words are not blockers.  Stop only when the shared action model
    # says the next action is the real final door.
    return classify_boundary_action(
        url=p.target_url, method=p.method, payload=p.payload,
        reason=str(p.reason or ""), expected=str(p.expected or ""), mode=str(p.mode or ""),
    ).hard_stop


def _probe_from_meta(p: PayloadCandidate) -> str | None:
    meta = p.meta or {}
    for key in ("state_probe_url", "baseline_url", "readback_url", "probe_url", "source_url"):
        val = meta.get(key)
        if isinstance(val, str) and val.startswith("http"):
            return val
    contract = meta.get("proof_contract")
    if isinstance(contract, dict):
        for key in ("state_probe_url", "readback_url", "baseline_url"):
            val = contract.get(key)
            if isinstance(val, str) and val.startswith("http"):
                return val
    return None


def infer_state_probe_url(p: PayloadCandidate) -> str | None:
    explicit = _probe_from_meta(p)
    if explicit:
        return explicit
    if not p.target_url.startswith("http"):
        return None
    method = p.method.upper()
    if method in READ_METHODS:
        return p.target_url
    parsed = urlparse(p.target_url)
    path = parsed.path or "/"
    # For mutations, use same resource without query as conservative readback.
    # This is intentionally simple and deterministic; callers can override via meta.
    return urlunparse(parsed._replace(query="", fragment=""))


def should_use_before_after(p: PayloadCandidate) -> bool:
    if not _env_on("ALISX_BEFORE_AFTER_STATE_EXECUTOR", "true"):
        return False
    method = p.method.upper()
    if method in READ_METHODS:
        return False
    blob = (p.module + " " + p.target_url + " " + str(p.expected) + " " + str(p.reason) + " " + json.dumps(p.meta, default=str)).lower()
    if any(x in blob for x in STATE_HINTS):
        return True
    if p.mode == "guarded":
        return True
    if "activehands" in p.module.lower() or "active hands" in p.module.lower():
        return True
    hand_id = (p.meta or {}).get("hand_id")
    return isinstance(hand_id, str) and bool(hand_id)


class BeforeAfterStateExecutor:
    def __init__(self, fetcher: Any, oracle: Any, operator: str = "kraeved"):
        self.fetcher = fetcher
        self.oracle = oracle
        self.operator = operator

    async def run(self, p: PayloadCandidate, role: Role, headers: dict[str, str], body: Any, credentials: str = "include") -> BeforeAfterResult:
        if _looks_dangerous(p) and not (allow_legacy_destructive() or lab_max_power_enabled()):
            return BeforeAfterResult(
                verdict="BLOCKED",
                reason="before/after executor blocked destructive or money-movement action",
                status=None,
                evidence={"blocked_by": "before_after_state_executor", "target": p.target_url},
            )

        probe_url = infer_state_probe_url(p)
        if not probe_url:
            return BeforeAfterResult(
                verdict="STATE_PROBE_UNAVAILABLE",
                reason="no bounded state probe URL could be inferred",
                status=None,
                evidence={"target": p.target_url, "method": p.method},
            )

        probe_headers = dict(headers or {})
        probe_headers.setdefault("X-ALIS-State-Probe", "before_after")
        action_headers = dict(headers or {})
        action_headers.setdefault("X-ALIS-State-Action", "before_after")

        pre_resp = await self.fetcher.fetch(role, "GET", probe_url, probe_headers, None, credentials=credentials)
        action_resp = await self.fetcher.fetch(role, p.method.upper(), p.target_url, action_headers, body, credentials=credentials)
        post_resp = await self.fetcher.fetch(role, "GET", probe_url, probe_headers, None, credentials=credentials)

        pre = _snapshot("before", pre_resp)
        action = compact_response(action_resp)
        post = _snapshot("after", post_resp)
        score, markers = self.oracle.analyze_body(action_resp.get("body"))
        verdict, reason = self._classify(p, pre, action_resp, post, score, markers)
        return BeforeAfterResult(
            verdict=verdict,
            reason=reason,
            status=action_resp.get("status"),
            semantic_score=score,
            markers=markers,
            evidence={
                "probe_url": probe_url,
                "before": asdict(pre),
                "action": action,
                "after": asdict(post),
                "state_hash_changed": pre.body_hash != post.body_hash,
                "schema_changed": pre.schema != post.schema,
                "expected": p.expected,
                "payload_reason": p.reason,
                "compact_only": True,
            },
        )

    def _classify(self, p: PayloadCandidate, pre: StateSnapshot, action_resp: dict[str, Any], post: StateSnapshot, score: int, markers: list[str]) -> tuple[str, str]:
        status = action_resp.get("status")
        if status is None:
            return "REPLAY_FAILED", action_resp.get("error") or "action produced no response"
        try:
            status_i = int(status)
        except Exception:
            return "CHECKED", f"non-numeric action status={status}"
        if status_i in {400, 401, 403, 404, 409, 422}:
            return "PROTECTED", "mutation/state probe rejected or denied"
        if status_i >= 500:
            return "SUSPECT", "server error during before/after state proof"

        state_changed = bool(pre.body_hash and post.body_hash and pre.body_hash != post.body_hash)
        schema_changed = pre.schema != post.schema
        expected = str(p.expected or "").lower()
        if 200 <= status_i < 300 and state_changed:
            if "deny" in expected or "sanitize" in expected:
                return "CONFIRMED_STATE_CHANGE", "2xx mutation changed readback state where denial/sanitization was expected"
            return "STATE_CHANGED", "2xx mutation produced measurable before/after state drift"
        if 200 <= status_i < 300 and schema_changed:
            return "STATE_SCHEMA_DRIFT", "2xx mutation changed readback schema without body-hash drift"
        if 200 <= status_i < 300 and (score >= int(os.getenv("ALISX_STATE_ACTION_SUSPECT_SCORE", "45")) or markers):
            return "SUSPECT_ACTION_ACCEPTED", "2xx mutation accepted with private/business markers but no readback drift"
        if 200 <= status_i < 300:
            return "CHECKED_NO_STATE_DRIFT", "2xx mutation accepted but before/after probe did not change"
        return "CHECKED", f"status={status_i} without strong state signal"
