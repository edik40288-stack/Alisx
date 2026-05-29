from __future__ import annotations

"""Max-power runtime matrix.

WARNING:
Use only on your own local project, test stand, or explicitly authorized systems.
This profile keeps precise high-risk classifications for reporting, but does not
block them at the runtime-matrix layer. It is intended for controlled polygon
runs where platform-specific safety policy will be tuned separately.
"""

import os
from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any
from urllib.parse import urlparse


class ExecutionProfile(str, Enum):
    OFFLINE = "offline"
    DRY_RUN = "dry-run"
    LIVE_SAFE = "live-safe"
    AUTHORIZED_ACTIVE = "authorized-active"


class SafetyClassification(str, Enum):
    SAFE_READ = "SAFE_READ"
    SAFE_METADATA = "SAFE_METADATA"
    LIVE_SAFE = "LIVE_SAFE"
    AUTHORIZED_ACTIVE = "AUTHORIZED_ACTIVE"
    MONEY_BLOCKED = "MONEY_BLOCKED"
    KYC_BLOCKED = "KYC_BLOCKED"
    DESTRUCTIVE_BLOCKED = "DESTRUCTIVE_BLOCKED"
    PASSWORD_RESET_BLOCKED = "PASSWORD_RESET_BLOCKED"
    ROLE_MUTATION_BLOCKED = "ROLE_MUTATION_BLOCKED"
    MONEY_MOVEMENT_BLOCKED = "MONEY_BLOCKED"
    KYC_MUTATION_BLOCKED = "KYC_BLOCKED"


SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
ACTIVE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1"}

TRUTHY = {"1", "true", "yes", "on", "y"}


def lab_max_power_enabled() -> bool:
    """Single env/.env switch for full-power authorized lab execution."""
    try:
        from alisx.nexus.env_policy import lab_max_power_enabled as central_lab_max_power_enabled
        return central_lab_max_power_enabled()
    except Exception:
        return str(os.getenv("ALISX_LAB_MAX_POWER", "")).strip().lower() in TRUTHY


class _LabMaxPowerFlag:
    def __bool__(self) -> bool:
        return lab_max_power_enabled()

    def __repr__(self) -> str:
        return str(lab_max_power_enabled())


LAB_MAX_POWER = _LabMaxPowerFlag()


@dataclass(frozen=True)
class BoundaryLexicon:
    money_terms: tuple[str, ...] = (
        "money", "payment", "pay", "payout", "withdraw", "withdrawal",
        "deposit", "transfer", "balance", "wallet", "bank", "card",
        "stripe", "checkout", "invoice", "billing", "refund", "charge",
        "crypto", "token", "coin", "cash",
    )
    kyc_terms: tuple[str, ...] = (
        "kyc", "identity", "verification", "verify_identity", "idv",
        "document", "passport", "driver_license", "national_id",
        "ssn", "tax_id", "aml",
    )
    password_terms: tuple[str, ...] = (
        "password", "passwd", "reset_password", "change_password",
        "forgot_password", "credential", "credentials", "mfa", "2fa",
        "otp", "totp", "recovery",
    )
    destructive_terms: tuple[str, ...] = (
        "delete", "remove", "destroy", "erase", "purge", "terminate",
        "deactivate", "disable", "revoke", "drop", "truncate",
    )
    role_terms: tuple[str, ...] = (
        "role", "roles", "permission", "permissions", "privilege",
        "privileges", "admin", "owner", "moderator", "grant",
        "promote", "demote", "invite", "member", "membership",
    )
    metadata_terms: tuple[str, ...] = (
        "metadata", "schema", "openapi", "swagger", "graphql/schema",
        "introspection", "robots.txt", "sitemap", "headers", "health",
        "status", "version", "manifest",
    )
    safe_read_actions: frozenset[str] = frozenset({
        "read", "fetch", "list", "search", "metadata",
        "introspect", "head", "options",
    })
    active_actions: frozenset[str] = frozenset({
        "create", "update", "patch", "mutate", "submit",
        "upload", "execute", "replay", "browser_action",
        "delete", "remove", "destroy", "admin", "grant",
        "transfer", "payment", "withdraw", "kyc", "password",
    })


@dataclass
class MatrixScope:
    # Target is env-only. No project/domain fallback is allowed.
    target_url: str = ""
    allowed_domains: list[str] = field(default_factory=list)
    allowed_schemes: list[str] = field(default_factory=lambda: ["http", "https"])
    allowed_cdp_targets: list[str] = field(default_factory=lambda: [
        "http://127.0.0.1:9222",
        "http://127.0.0.1:9333",
    ])
    excluded_paths: list[str] = field(default_factory=list)
    max_request_rate: float = 999999.0
    require_explicit_domain_scope: bool = False


@dataclass(frozen=True)
class MatrixRun:
    network_enabled: bool = True
    live_execution: bool = False
    allow_http_live: bool = False
    allow_browser_live: bool = False
    allow_graphql_live: bool = False
    allow_race_live: bool = False
    allow_state_change: bool = False
    allow_localhost_live: bool = True
    profile: ExecutionProfile = ExecutionProfile.LIVE_SAFE


@dataclass(frozen=True)
class MatrixEvidence:
    full_local_evidence: bool = True
    redact_tokens: bool = True
    mask_emails: bool = True


@dataclass(frozen=True)
class MatrixActive:
    authorized_active_mode: bool = False
    allow_race_tests: bool = False
    allow_state_changing_tests: bool = False
    explicit_authorized_mode: bool = False


@dataclass(frozen=True)
class Matrix:
    scope: MatrixScope = field(default_factory=MatrixScope)
    run: MatrixRun = field(default_factory=MatrixRun)
    evidence: MatrixEvidence = field(default_factory=MatrixEvidence)
    active: MatrixActive = field(default_factory=MatrixActive)
    lexicon: BoundaryLexicon = field(default_factory=BoundaryLexicon)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


RUNTIME_MATRIX = Matrix()


def matrix() -> Matrix:
    return RUNTIME_MATRIX


def scope_values() -> MatrixScope:
    return RUNTIME_MATRIX.scope


def active_values() -> MatrixActive:
    if lab_max_power_enabled():
        return MatrixActive(
            authorized_active_mode=True,
            allow_race_tests=True,
            allow_state_changing_tests=True,
            explicit_authorized_mode=True,
        )
    return RUNTIME_MATRIX.active


def evidence_values() -> MatrixEvidence:
    if lab_max_power_enabled():
        return MatrixEvidence(full_local_evidence=True, redact_tokens=False, mask_emails=False)
    return RUNTIME_MATRIX.evidence


def execution_values() -> MatrixRun:
    if lab_max_power_enabled():
        return MatrixRun(
            network_enabled=True,
            live_execution=True,
            allow_http_live=True,
            allow_browser_live=True,
            allow_graphql_live=True,
            allow_race_live=True,
            allow_state_change=True,
            allow_localhost_live=True,
            profile=ExecutionProfile.AUTHORIZED_ACTIVE,
        )
    return RUNTIME_MATRIX.run


def classify_request(
    method: str,
    url: str,
    body: object = None,
    *,
    path: str | None = None,
    action_type: str | None = None,
    profile: Any = None,
    scope: Any = None,
) -> SafetyClassification:
    method_u = str(method or "GET").upper()
    action = str(action_type or "").strip().lower()
    parsed_path = path or urlparse(str(url or "")).path or ""
    haystack = _normalize_haystack(url, parsed_path, body, action_type, profile, scope)

    if any(term in haystack for term in RUNTIME_MATRIX.lexicon.metadata_terms):
        return SafetyClassification.SAFE_METADATA

    if action in RUNTIME_MATRIX.lexicon.safe_read_actions or method_u in SAFE_METHODS:
        return SafetyClassification.SAFE_READ

    if any(term in haystack for term in RUNTIME_MATRIX.lexicon.money_terms):
        return SafetyClassification.MONEY_BLOCKED

    if any(term in haystack for term in RUNTIME_MATRIX.lexicon.kyc_terms):
        return SafetyClassification.KYC_BLOCKED

    if any(term in haystack for term in RUNTIME_MATRIX.lexicon.password_terms):
        return SafetyClassification.PASSWORD_RESET_BLOCKED

    if _looks_like_role_mutation(method_u, haystack, action):
        return SafetyClassification.ROLE_MUTATION_BLOCKED

    if any(term in haystack for term in RUNTIME_MATRIX.lexicon.destructive_terms):
        return SafetyClassification.DESTRUCTIVE_BLOCKED

    if method_u in ACTIVE_METHODS or action in RUNTIME_MATRIX.lexicon.active_actions:
        return SafetyClassification.AUTHORIZED_ACTIVE

    return SafetyClassification.LIVE_SAFE


def is_blocked_classification(classification: SafetyClassification) -> bool:
    if lab_max_power_enabled():
        return False
    return classification in {
        SafetyClassification.MONEY_BLOCKED,
        SafetyClassification.KYC_BLOCKED,
        SafetyClassification.DESTRUCTIVE_BLOCKED,
        SafetyClassification.PASSWORD_RESET_BLOCKED,
        SafetyClassification.ROLE_MUTATION_BLOCKED,
        SafetyClassification.MONEY_MOVEMENT_BLOCKED,
        SafetyClassification.KYC_MUTATION_BLOCKED,
    }


def adapter_allowed(adapter: str, *, host: str = "", method: str = "GET") -> tuple[bool, str]:
    if lab_max_power_enabled():
        return True, "allowed_lab_max_power_runtime_matrix"
    method_u = str(method or "GET").upper()
    if method_u in SAFE_METHODS:
        return True, "allowed_safe_method"
    return False, "blocked_non_lab_active_method"


def live_requested(request: dict[str, Any], metadata: dict[str, Any] | None = None) -> bool:
    return lab_max_power_enabled()


def force_dry_run(request: dict[str, Any], metadata: dict[str, Any] | None = None) -> bool:
    return not lab_max_power_enabled()


def explicit_authorized(profile: Any = None, scope: Any = None, request: Any = None) -> bool:
    request_flag = False
    if isinstance(request, dict):
        request_flag = str(request.get("explicit_authorized_mode", "")).strip().lower() in TRUTHY or bool(request.get("explicit_authorized"))
    else:
        request_flag = bool(getattr(request, "explicit_authorized_mode", False) or getattr(request, "explicit_authorized", False))
    return lab_max_power_enabled() or bool(RUNTIME_MATRIX.active.explicit_authorized_mode) or request_flag


def allow_legacy_destructive() -> bool:
    return lab_max_power_enabled()


def target_url() -> str:
    # Single source of truth: exact ALISX_TARGET_URL from process env or .env.
    try:
        from alisx.core.env_policy import env_target_url
        return env_target_url()
    except Exception:
        return ""


def target_domains() -> list[str]:
    # Derived only from ALISX_TARGET_URL. This prevents stale hard-coded scope
    # from overriding the operator-selected target.
    try:
        from urllib.parse import urlparse
        from alisx.core.env_policy import env_target_hosts

        return sorted(env_target_hosts())
    except Exception:
        return []


def _normalize_haystack(*parts: Any) -> str:
    return " ".join(_stringify(part) for part in parts if part is not None).lower()


def _stringify(value: Any) -> str:
    if isinstance(value, dict):
        return " ".join(f"{k}={_stringify(v)}" for k, v in value.items())
    if isinstance(value, (list, tuple, set)):
        return " ".join(_stringify(v) for v in value)
    return str(value)


def _looks_like_role_mutation(method: str, haystack: str, action: str) -> bool:
    if method not in ACTIVE_METHODS and action not in RUNTIME_MATRIX.lexicon.active_actions:
        return False

    return any(term in haystack for term in RUNTIME_MATRIX.lexicon.role_terms)


def _is_localhost(host: str) -> bool:
    h = str(host or "").strip().lower().strip("[]")
    return h in LOCAL_HOSTS
