from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import Any
from urllib.parse import urlparse
import os

from alisx.core.decision_contract import FindingCandidate, stable_id
from alisx.core.env_policy import env_int, lab_max_power_enabled, running_under_pytest


DEFAULT_BUSINESS_STATES = (
    "UNVERIFIED_ACCOUNT",
    "KYC_REQUIRED",
    "EMAIL_UNVERIFIED",
    "PHONE_UNVERIFIED",
    "NO_WALLET",
    "NO_2FA",
    "LOW_PRIVILEGE",
    "VICTIM_OBJECT_ACCESS",
    "ADMIN_ROUTE_VISIBLE",
    "GRAPHQL_HIDDEN_FIELD",
)


@dataclass(frozen=True)
class DoorBudget:
    min_mutations_per_door: int = 7
    max_mutations_per_door: int = 25
    max_total_attempts: int = 5000
    retry_successful_signal: int = 3
    retry_inconclusive_signal: int = 2
    adaptive_signal_min_attempts: int = 20
    stop_after_confirmed_per_family: bool = False
    no_progress_attempt_limit: int = 5
    max_semantic_repeats: int = 2

    @classmethod
    def from_env(cls) -> "DoorBudget":
        # MAX_POWER means exhaustive local polygon proofing. Normal mode keeps the
        # conservative historical behavior unless explicit env overrides are set.
        pipeline_dry_run = str(os.getenv("ALISX_PIPELINE_DRY_RUN", "")).strip().lower() in {"1", "true", "yes", "on"}
        max_power = lab_max_power_enabled() and not pipeline_dry_run
        return cls(
            min_mutations_per_door=env_int("MIN_MUTATIONS_PER_DOOR", 7 if max_power else 1),
            max_mutations_per_door=env_int("MAX_MUTATIONS_PER_DOOR", 25 if max_power else 3),
            max_total_attempts=env_int("MAX_TOTAL_MUTATION_ATTEMPTS", 5000 if max_power else 200),
            retry_successful_signal=env_int("RETRY_SUCCESSFUL_SIGNAL", 3 if max_power else 1),
            retry_inconclusive_signal=env_int("RETRY_INCONCLUSIVE_SIGNAL", 2 if max_power else 0),
            adaptive_signal_min_attempts=env_int("ADAPTIVE_SIGNAL_MIN_ATTEMPTS", 20 if max_power else 5),
            stop_after_confirmed_per_family=False if max_power else bool(env_int("STOP_AFTER_CONFIRMED_PER_FAMILY", 1)),
            no_progress_attempt_limit=env_int("NO_PROGRESS_ATTEMPT_LIMIT", 7 if max_power else 4),
            max_semantic_repeats=env_int("MAX_SEMANTIC_REPEATS", 2),
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class DoorCampaignPolicy:
    enabled: bool = True
    budget: DoorBudget = field(default_factory=DoorBudget.from_env)

    @classmethod
    def from_env(cls) -> "DoorCampaignPolicy":
        # The layer is mandatory in MAX_POWER. It can also be enabled explicitly
        # in normal mode by setting ALISX_DOOR_CAMPAIGN_ENABLED=true.
        from alisx.core.env_policy import env_bool
        pipeline_dry_run = str(os.getenv("ALISX_PIPELINE_DRY_RUN", "")).strip().lower() in {"1", "true", "yes", "on"}
        decision_only = str(os.getenv("ALISX_DECISION_ONLY_MODE", "")).strip().lower() in {"1", "true", "yes", "on"}
        explicit = os.getenv("ALISX_DOOR_CAMPAIGN_ENABLED")
        if explicit is not None and explicit.strip().lower() in {"0", "false", "no", "off", "n"}:
            enabled = False
        elif pipeline_dry_run or decision_only:
            enabled = False
        elif lab_max_power_enabled():
            # MAX_POWER is an explicit local-polygon execution mode; do not let
            # generic pytest detection accidentally deactivate Door -> Keyring ->
            # Mutation Campaign when the operator requested full pressure.
            enabled = True
        elif running_under_pytest():
            enabled = False
        else:
            enabled = env_bool("DOOR_CAMPAIGN_ENABLED", False)
        return cls(enabled=enabled, budget=DoorBudget.from_env())


@dataclass(frozen=True)
class Door:
    door_id: str
    family: str
    state: str
    request: dict[str, Any]
    source_candidate_id: str = ""
    path: str = ""
    method: str = "GET"
    is_graphql: bool = False
    budget: DoorBudget = field(default_factory=DoorBudget.from_env)
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["budget"] = self.budget.to_dict()
        return data


def build_door(candidate: FindingCandidate, *, budget: DoorBudget | None = None) -> Door | None:
    request = _extract_request(candidate)
    if not request:
        return None
    url = str(request.get("url") or request.get("endpoint") or request.get("uri") or "")
    path = urlparse(url).path or str(request.get("path") or "") or "/"
    method = str(request.get("method") or "GET").upper()
    family = _family_from_request(path, method, request, candidate)
    state = _state_from_candidate(candidate, path, request)
    graphql = _is_graphql_request(path, request)
    seed = {"candidate_id": candidate.candidate_id, "url": url, "method": method, "family": family, "state": state}
    return Door(
        door_id=stable_id(seed, prefix="door"),
        family=family,
        state=state,
        request=dict(request),
        source_candidate_id=candidate.candidate_id,
        path=path,
        method=method,
        is_graphql=graphql,
        budget=budget or DoorBudget.from_env(),
        metadata={"candidate_title": candidate.title, "candidate_source": candidate.source, "candidate_metadata": dict(candidate.metadata or {})},
    )


def _extract_request(candidate: FindingCandidate) -> dict[str, Any]:
    sources = [candidate.target, candidate.metadata]
    for src in sources:
        if not isinstance(src, dict):
            continue
        for key in ("request", "envelope", "http_request", "probe_request", "replay_request", "target_request"):
            value = src.get(key)
            if isinstance(value, dict) and (value.get("url") or value.get("endpoint") or value.get("path")):
                return dict(value)
        if src.get("url") or src.get("endpoint") or src.get("path"):
            return dict(src)
    return {}


def _family_from_request(path: str, method: str, request: dict[str, Any], candidate: FindingCandidate) -> str:
    hay = " ".join([path, method, candidate.title, candidate.hypothesis, str(candidate.metadata), str(request)]).lower()
    mapping = [
        ("wallet_access", ("wallet", "balance", "portfolio", "withdraw", "deposit", "beneficiary", "payout")),
        ("transaction_access", ("transaction", "activity", "history", "order", "invoice", "payment")),
        ("workflow_bypass", ("step", "flow", "wizard", "complete", "final", "callback")),
        ("kyc_state", ("kyc", "verification", "verified", "identity", "document")),
        ("admin_route", ("admin", "moderator", "staff", "internal")),
        ("graphql_access", ("graphql", "query", "mutation", "resolver")),
        ("object_access", ("id", "uuid", "account", "user", "profile", "object")),
    ]
    for family, keywords in mapping:
        if any(k in hay for k in keywords):
            return family
    return "generic_business_state"


def _state_from_candidate(candidate: FindingCandidate, path: str, request: dict[str, Any]) -> str:
    meta = candidate.metadata or {}
    for key in ("business_state", "account_state", "state", "door_state"):
        value = meta.get(key) if isinstance(meta, dict) else None
        if isinstance(value, str) and value.strip():
            return value.strip().upper()
    hay = " ".join([path, candidate.title, candidate.hypothesis, str(meta), str(request)]).lower()
    if "kyc" in hay:
        return "KYC_REQUIRED"
    if "email" in hay and "unverified" in hay:
        return "EMAIL_UNVERIFIED"
    if "phone" in hay and "unverified" in hay:
        return "PHONE_UNVERIFIED"
    if "2fa" in hay or "mfa" in hay:
        return "NO_2FA"
    if "admin" in hay:
        return "ADMIN_ROUTE_VISIBLE"
    if "graphql" in hay:
        return "GRAPHQL_HIDDEN_FIELD"
    if "victim" in hay or "foreign" in hay or "owner" in hay:
        return "VICTIM_OBJECT_ACCESS"
    if "wallet" in hay:
        return "NO_WALLET"
    return "UNVERIFIED_ACCOUNT"


def _is_graphql_request(path: str, request: dict[str, Any]) -> bool:
    body = request.get("json") or request.get("body") or request.get("graphql") or {}
    return "graphql" in path.lower() or bool(request.get("graphql_query") or request.get("operationName") or (isinstance(body, dict) and (body.get("query") or body.get("operationName"))))
