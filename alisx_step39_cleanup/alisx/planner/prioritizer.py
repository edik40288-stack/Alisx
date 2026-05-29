from __future__ import annotations

"""Canonical Priority Brain for ALISX.

The prioritizer orders ProbePlan records for execution.  It is deliberately not
an execution or decision authority: it only scores already-planned probes so the
pipeline spends time on high-value, safe, low-noise checks first.
"""

from dataclasses import dataclass, field
from typing import Any, Iterable
from urllib.parse import urlparse

from alisx.core.noise_control import assess_candidate
try:
    from alisx.learning.experience_memory import ExperienceMemory
except Exception:  # pragma: no cover - learning layer is optional during bootstrap
    ExperienceMemory = None  # type: ignore
try:
    from alisx.learning.false_positive_memory import FalsePositiveMemory
except Exception:  # pragma: no cover - learning layer is optional during bootstrap
    FalsePositiveMemory = None  # type: ignore
try:
    from alisx.learning.strategy_memory import StrategyMemory
except Exception:  # pragma: no cover - learning layer is optional during bootstrap
    StrategyMemory = None  # type: ignore

HIGH_VALUE_TERMS = {
    "wallet",
    "account",
    "tenant",
    "org",
    "organization",
    "kyc",
    "session",
    "admin",
    "withdraw",
    "transfer",
    "payment",
    "payout",
    "invoice",
    "order",
    "transaction",
}
LOW_VALUE_TERMS = {
    "static",
    "asset",
    "assets",
    "favicon",
    "robots.txt",
    "sitemap.xml",
    "login",
    "signup",
    "register",
    "nonce",
    "redirect",
}
SAFE_RISKS = {"read_only", "metadata", "safe_read", "live_safe"}
RISK_PENALTY_TERMS = {"active", "money", "destructive", "password", "kyc_mutation"}
STATIC_EXTENSIONS = (".css", ".js", ".mjs", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2", ".ttf")


@dataclass(frozen=True)
class PriorityAssessment:
    score: int
    queue: str
    reasons: list[str] = field(default_factory=list)
    noise: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "score": self.score,
            "queue": self.queue,
            "reasons": list(self.reasons),
            "noise": dict(self.noise),
        }


class PriorityBrain:
    """Score and order ProbePlan-like dictionaries."""

    def __init__(self, *, experience_memory: Any | None = None, strategy_memory: Any | None = None, false_positive_memory: Any | None = None, use_experience_memory: bool = True, use_strategy_memory: bool = True, use_false_positive_memory: bool = True) -> None:
        self.experience_memory = experience_memory
        self.strategy_memory = strategy_memory
        self.false_positive_memory = false_positive_memory
        if self.experience_memory is None and use_experience_memory and ExperienceMemory is not None:
            try:
                self.experience_memory = ExperienceMemory.load()
            except Exception:
                self.experience_memory = None
        if self.strategy_memory is None and use_strategy_memory and StrategyMemory is not None:
            try:
                self.strategy_memory = StrategyMemory.load()
            except Exception:
                self.strategy_memory = None
        if self.false_positive_memory is None and use_false_positive_memory and FalsePositiveMemory is not None:
            try:
                self.false_positive_memory = FalsePositiveMemory.load()
            except Exception:
                self.false_positive_memory = None

    def prioritize(self, probes: Iterable[dict[str, Any]] | dict[str, Any] | None) -> list[dict[str, Any]]:
        items = _probe_list(probes)
        enriched: list[dict[str, Any]] = []
        for index, probe in enumerate(items):
            item = dict(probe)
            assessment = self.score_probe(item)
            final_score = assessment.score
            queue = assessment.queue
            if self.experience_memory is not None:
                advice = self.experience_memory.advise(item)
                final_score = max(0, min(100, final_score + advice.score_delta))
                item["experience_memory"] = advice.to_dict()
                if advice.queue_hint != "normal":
                    queue = advice.queue_hint
            if self.strategy_memory is not None:
                strategy_advice = self.strategy_memory.suggest_for_probe(item)
                if strategy_advice.suggestions:
                    metadata = dict(item.get("metadata") or {})
                    metadata["strategy_memory"] = strategy_advice.to_dict()
                    item["metadata"] = metadata
                    final_score = max(0, min(100, final_score + min(6, len(strategy_advice.suggestions) * 2)))
            if self.false_positive_memory is not None:
                fp_advice = self.false_positive_memory.advise(item)
                item["false_positive_memory"] = fp_advice.to_dict()
                if fp_advice.suppress:
                    item["known_false_positive"] = True
                    item["skip_reason"] = ";".join(fp_advice.reasons)
                    final_score = max(0, min(100, final_score + fp_advice.score_delta))
                    queue = fp_advice.queue_hint
            item["priority"] = final_score
            item["priority_queue"] = queue
            item["priority_assessment"] = assessment.to_dict()
            item.setdefault("execution_order", index)
            enriched.append(item)
        return sorted(enriched, key=lambda p: (int(p.get("priority") or 0), _safe_rank(p), -int(p.get("execution_order") or 0)), reverse=True)

    def top(self, probes: Iterable[dict[str, Any]] | dict[str, Any] | None, *, limit: int = 20) -> list[dict[str, Any]]:
        return self.prioritize(probes)[: max(0, int(limit))]

    def score_probe(self, probe: dict[str, Any]) -> PriorityAssessment:
        path = _path_of(probe).lower()
        text = _text_blob(probe)
        risk = str(probe.get("risk") or "").lower()
        status = str(probe.get("status") or "EXECUTABLE").upper()
        probe_type = str(probe.get("probe_type") or "").lower()
        metadata = probe.get("metadata") if isinstance(probe.get("metadata"), dict) else {}
        baseline = probe.get("baseline_request") if isinstance(probe.get("baseline_request"), dict) else {}
        mutation = probe.get("mutation") if isinstance(probe.get("mutation"), dict) else {}

        candidate = _candidate_from_probe(probe)
        noise = assess_candidate(candidate).to_dict()
        score = 50
        reasons: list[str] = []

        if status == "BLOCKED":
            score -= 80; reasons.append("blocked_plan")
        if probe_type in {"forced_owner", "graphql_variable_swap", "role_differential", "safe_transition"}:
            score += 15; reasons.append("executable_security_probe")
        if _has_any(text, HIGH_VALUE_TERMS):
            score += 18; reasons.append("high_value_domain")
        if any(term in text for term in ("wallet", "kyc", "session", "admin")):
            score += 10; reasons.append("wallet_kyc_session_admin")
        if baseline.get("graphql") or "graphql" in text or "variables." in text:
            score += 16; reasons.append("graphql_variables")
        if _owner_linked(probe):
            score += 18; reasons.append("owner_linked_entity")
        if probe.get("actor") and probe.get("control_actor"):
            score += 8; reasons.append("role_or_actor_differential")
        if metadata.get("preconditions") or "precondition" in text or probe_type == "safe_transition":
            score += 12; reasons.append("state_transition")
        if risk in SAFE_RISKS or risk == "read_only":
            score += 8; reasons.append("safe_first")
        if "authorized_active" in risk or any(term in risk for term in RISK_PENALTY_TERMS):
            score -= 18; reasons.append("higher_execution_risk")

        if _is_static_path(path) or _has_any(text, LOW_VALUE_TERMS):
            score -= 35; reasons.append("low_value_or_public_surface")
        if _nonce_only(probe, noise):
            score -= 55; reasons.append("nonce_only_diff")
        if probe.get("redirect_only") or metadata.get("redirect_only") or "redirect-only" in text or "redirect_only" in text:
            score -= 30; reasons.append("redirect_only")
        if "login" in path or "signup" in path or "register" in path:
            score -= 22; reasons.append("login_signup_surface")

        score += max(-20, min(20, int(noise.get("priority") or 50) - 50))
        if noise.get("queue") == "high":
            reasons.append("noise_control_high_queue")
        elif noise.get("queue") == "low":
            reasons.append("noise_control_low_queue")

        score = max(0, min(100, score))
        queue = "high" if score >= 75 and status != "BLOCKED" else "normal" if score >= 40 and status != "BLOCKED" else "low"
        return PriorityAssessment(score=score, queue=queue, reasons=_dedupe_reasons(reasons), noise=noise)


def prioritize_probes(probes: Iterable[dict[str, Any]] | dict[str, Any] | None) -> list[dict[str, Any]]:
    return PriorityBrain().prioritize(probes)


def top_probes(probes: Iterable[dict[str, Any]] | dict[str, Any] | None, *, limit: int = 20) -> list[dict[str, Any]]:
    return PriorityBrain().top(probes, limit=limit)


def _candidate_from_probe(probe: dict[str, Any]) -> dict[str, Any]:
    baseline = probe.get("baseline_request") if isinstance(probe.get("baseline_request"), dict) else {}
    mutation = probe.get("mutation") if isinstance(probe.get("mutation"), dict) else {}
    metadata = probe.get("metadata") if isinstance(probe.get("metadata"), dict) else {}
    path = _path_of(probe)
    return {
        "url": baseline.get("url") or path,
        "endpoint": baseline.get("path") or path,
        "method": baseline.get("method") or probe.get("method") or "GET",
        "executable": str(probe.get("status") or "EXECUTABLE").upper() != "BLOCKED",
        "executable_request": bool(baseline),
        "owner_linked": _owner_linked(probe),
        "owner_markers": probe.get("confirmed_conditions") or metadata.get("owner_markers"),
        "capability_markers": metadata.get("capability") or mutation.get("capability"),
        "authenticated": baseline.get("actor") not in {None, "anonymous"},
        "graphql_variables": baseline.get("graphql") or any(str(k).startswith("variables.") for k in (mutation.get("replace") or {}).keys()),
        "workflow_preconditions": metadata.get("preconditions"),
        "redirect_only": probe.get("redirect_only") or metadata.get("redirect_only"),
        "json": mutation,
    }


def _path_of(probe: dict[str, Any]) -> str:
    baseline = probe.get("baseline_request") if isinstance(probe.get("baseline_request"), dict) else {}
    endpoint = baseline.get("path") or baseline.get("url") or probe.get("endpoint") or probe.get("path") or ""
    parsed = urlparse(str(endpoint))
    return parsed.path or str(endpoint) or "/"


def _text_blob(probe: dict[str, Any]) -> str:
    return str(probe).lower()


def _has_any(text: str, terms: set[str]) -> bool:
    return any(term in text for term in terms)


def _owner_linked(probe: dict[str, Any]) -> bool:
    mutation = probe.get("mutation") if isinstance(probe.get("mutation"), dict) else {}
    metadata = probe.get("metadata") if isinstance(probe.get("metadata"), dict) else {}
    blob = str({"mutation": mutation, "metadata": metadata, "conditions": probe.get("confirmed_conditions")}).lower()
    return any(term in blob for term in ("victim", "owner", "wallet_id", "account_id", "tenant_id", "user_id"))


def _is_static_path(path: str) -> bool:
    return path.endswith(STATIC_EXTENSIONS) or any(part in path for part in ("/_next/", "/static/", "/assets/"))


def _nonce_only(probe: dict[str, Any], noise: dict[str, Any]) -> bool:
    metadata = probe.get("metadata") if isinstance(probe.get("metadata"), dict) else {}
    return bool(probe.get("only_nonce_diff") or metadata.get("only_nonce_diff") or noise.get("only_nonce_diff") or "nonce-only" in _text_blob(probe) or "nonce_only" in _text_blob(probe))


def _probe_list(value: Any) -> list[dict[str, Any]]:
    if isinstance(value, dict):
        if isinstance(value.get("probes"), list):
            return _probe_list(value.get("probes"))
        if isinstance(value.get("plans"), list):
            return _probe_list(value.get("plans"))
        return [dict(value)] if value else []
    if isinstance(value, Iterable) and not isinstance(value, (str, bytes)):
        return [dict(item) for item in value if isinstance(item, dict)]
    return []


def _safe_rank(probe: dict[str, Any]) -> int:
    risk = str(probe.get("risk") or "").lower()
    return 1 if risk in SAFE_RISKS or risk == "read_only" else 0


def _dedupe_reasons(reasons: list[str]) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for reason in reasons:
        if reason not in seen:
            seen.add(reason)
            out.append(reason)
    return out
