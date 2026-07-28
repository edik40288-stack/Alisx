from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import json
import time
from typing import Any

from .env import env_bool, env_csv, env_float, env_int, env_str, load_dotenv


def _json_object_env(name: str, default: dict[str, Any] | None = None) -> dict[str, Any]:
    raw = env_str(name, "").strip()
    if not raw:
        return dict(default or {})
    try:
        obj = json.loads(raw)
    except Exception as exc:
        raise ValueError(f"{name} must be a JSON object") from exc
    if not isinstance(obj, dict):
        raise ValueError(f"{name} must be a JSON object")
    return obj


def _csv_upper(name: str, default: list[str]) -> list[str]:
    return [x.upper() for x in env_csv(name, default)]


def _csv_lower(name: str, default: list[str]) -> list[str]:
    return [x.lower() for x in env_csv(name, default)]


@dataclass(frozen=True)
class Stage2Config:
    # Input / scope
    context_path: Path
    allowed_hosts: list[str]
    confirm_authorized_target: bool

    # Auth / request identity
    session_state_path: Path | None
    cookie_header: str
    authorization_header: str
    extra_headers: dict[str, str]

    # Output / execution
    output_dir: Path
    run_id: str
    mode: str
    enable_network: bool
    allowed_methods: list[str]

    # Central policy switches. Stage-2 code classifies capability/risk; .env decides execution.
    execution_profile: str
    enable_execution_profile_gates: bool
    readonly_allowed_methods: list[str]
    safe_block_destructive_paths: bool
    state_changing_methods: list[str]
    destructive_methods: list[str]
    destructive_path_terms: list[str]
    enable_state_changing_baseline: bool
    enable_destructive_baseline: bool
    enable_state_changing_mutations: bool
    enable_destructive_mutations: bool
    enable_high_risk_mutations: bool
    enable_path_keyword_blocklist: bool
    blocked_path_keywords: list[str]
    allow_destructive: bool
    require_destructive_confirmation: bool
    destructive_confirmation_phrase: str
    execute_unconfirmed: bool

    # Limits / pacing
    max_endpoints: int
    max_mutations_per_endpoint: int
    max_total_requests: int
    rate_limit_rps: float
    timeout_seconds: float
    max_response_bytes: int
    auto_adapt_rate: bool
    retry_after_default_seconds: int

    # Baseline/workflow/request behavior
    workflow_setup_allowed_methods: list[str]
    sensitivity_oracle: bool
    sensitivity_oracle_methods: list[str]
    sensitivity_oracle_probe_value: str
    send_body_with_methods: list[str]
    content_type_methods: list[str]
    csrf_ttl_seconds: int
    refresh_csrf_before_mutation: bool
    csrf_refresh_method: str

    # Mutation family toggles
    enable_id_substitution: bool
    execute_id_substitution: bool
    enable_type_confusion: bool
    execute_type_confusion: bool
    enable_param_presence: bool
    execute_param_presence: bool
    enable_mass_assignment: bool
    execute_mass_assignment: bool
    enable_graphql_probing: bool
    execute_graphql_probing: bool
    enable_jwt_mutation: bool
    execute_jwt_mutation: bool
    enable_bfla_path_variants: bool
    execute_bfla_path_variants: bool
    enable_path_fuzzing: bool
    execute_path_fuzzing: bool

    # Hunter vulnerability families. Capabilities live in code; execution remains env policy.
    enable_auth_bypass_checks: bool
    execute_auth_bypass_checks: bool
    auth_bypass_drop_headers: list[str]
    enable_param_pollution: bool
    execute_param_pollution: bool
    param_pollution_values: list[str]
    enable_method_override: bool
    execute_method_override: bool
    method_override_values: list[str]
    enable_cors_probe: bool
    execute_cors_probe: bool
    cors_probe_origin: str

    # Mutation controls/data sources
    mutation_param_locations: list[str]
    param_presence_locations: list[str]
    mass_assignment_methods: list[str]
    id_name_regex: str
    role_name_regex: str
    id_candidates: list[str]
    max_id_candidates: int
    max_type_confusion_values_per_param: int
    mass_assignment_fields: dict[str, Any]
    max_mass_assignment_fields: int
    graphql_probe_queries: list[str]
    enable_default_graphql_probe: bool
    default_graphql_probe_query: str
    jwt_authorization_candidates: list[str]
    jwt_mutation_require_auth_evidence: bool
    graphql_endpoint_regex: str
    bfla_path_rewrites: dict[str, str]
    max_path_fuzz_candidates: int
    path_fuzz_max_seeds_per_endpoint: int

    # Comparator / proof / export
    time_anomaly_multiplier: float
    time_anomaly_min_seconds: float
    success_statuses: set[int]
    access_denied_statuses: set[int]
    redact_secrets: bool
    store_response_bodies: bool
    proof_replay_count: int
    generate_poc: bool
    poc_include_body_for_methods: list[str]

    # Target selection / attack-surface scoring. Code ranks; .env decides filters.
    prioritize_security_targets: bool
    skip_low_value_endpoints: bool
    selector_min_score: int
    selector_priority_keywords: list[str]
    selector_depriority_keywords: list[str]
    selector_content_path_keywords: list[str]
    selector_deprioritize_host_keywords: list[str]
    selector_static_extensions: list[str]
    selector_dedupe_similar_forms: bool
    selector_max_repeated_form_targets: int
    selector_app_page_form_penalty: int
    selector_article_penalty: int

    @staticmethod
    def from_env(dotenv_path: str | Path = ".env") -> "Stage2Config":
        load_dotenv(dotenv_path)
        extra_headers = {str(k): str(v) for k, v in _json_object_env("ALISX_STAGE2_EXTRA_HEADERS_JSON", {}).items()}
        session = env_str("ALISX_STAGE2_SESSION_STATE_PATH", "").strip()
        context_path = Path(env_str("ALISX_STAGE2_CONTEXT_PATH", "./out/stage1/target_context_schema.json"))
        if not session:
            candidate = context_path.parent / "session_state.secrets.json"
            session = str(candidate) if candidate.exists() else ""
        run_id = env_str("ALISX_STAGE2_RUN_ID", "").strip() or f"stage2-{int(time.time())}"
        mass_fields = _json_object_env("ALISX_STAGE2_MASS_ASSIGNMENT_FIELDS_JSON", {})
        rewrites = {str(k): str(v) for k, v in _json_object_env("ALISX_STAGE2_BFLA_PATH_REWRITES_JSON", {}).items()}
        return Stage2Config(
            context_path=context_path,
            allowed_hosts=env_csv("ALISX_ALLOWED_HOSTS", []),
            confirm_authorized_target=env_bool("ALISX_STAGE2_CONFIRM_AUTHORIZED_TARGET", False),
            session_state_path=Path(session) if session else None,
            cookie_header=env_str("ALISX_STAGE2_COOKIE_HEADER", ""),
            authorization_header=env_str("ALISX_STAGE2_AUTHORIZATION_HEADER", ""),
            extra_headers=extra_headers,
            output_dir=Path(env_str("ALISX_STAGE2_OUTPUT_DIR", "./out/stage2")),
            run_id=run_id,
            mode=env_str("ALISX_STAGE2_MODE", "run").lower(),
            enable_network=env_bool("ALISX_STAGE2_ENABLE_NETWORK", True),
            allowed_methods=_csv_upper("ALISX_STAGE2_ALLOWED_METHODS", ["GET", "HEAD", "OPTIONS"]),
            execution_profile=env_str("ALISX_STAGE2_EXECUTION_PROFILE", "readonly").lower(),
            enable_execution_profile_gates=env_bool("ALISX_STAGE2_ENABLE_EXECUTION_PROFILE_GATES", True),
            readonly_allowed_methods=_csv_upper("ALISX_STAGE2_READONLY_ALLOWED_METHODS", ["GET", "HEAD", "OPTIONS"]),
            safe_block_destructive_paths=env_bool("ALISX_STAGE2_SAFE_BLOCK_DESTRUCTIVE_PATHS", True),
            state_changing_methods=_csv_upper("ALISX_STAGE2_STATE_CHANGING_METHODS", ["POST", "PUT", "PATCH", "DELETE"]),
            destructive_methods=_csv_upper("ALISX_STAGE2_DESTRUCTIVE_METHODS", ["DELETE"]),
            destructive_path_terms=_csv_lower("ALISX_STAGE2_DESTRUCTIVE_PATH_TERMS", ["delete", "remove", "destroy", "refund", "withdraw", "transfer", "pay", "checkout", "submit", "upload", "create", "update", "edit"]),
            enable_state_changing_baseline=env_bool("ALISX_STAGE2_ENABLE_STATE_CHANGING_BASELINE", False),
            enable_destructive_baseline=env_bool("ALISX_STAGE2_ENABLE_DESTRUCTIVE_BASELINE", False),
            enable_state_changing_mutations=env_bool("ALISX_STAGE2_ENABLE_STATE_CHANGING_MUTATIONS", False),
            enable_destructive_mutations=env_bool("ALISX_STAGE2_ENABLE_DESTRUCTIVE_MUTATIONS", False),
            enable_high_risk_mutations=env_bool("ALISX_STAGE2_ENABLE_HIGH_RISK_MUTATIONS", False),
            enable_path_keyword_blocklist=env_bool("ALISX_STAGE2_ENABLE_PATH_KEYWORD_BLOCKLIST", True),
            blocked_path_keywords=_csv_lower("ALISX_STAGE2_BLOCKED_PATH_KEYWORDS", ["delete", "destroy", "transfer", "withdraw", "refund", "payment", "pay", "checkout", "order/submit", "admin/delete"]),
            allow_destructive=env_bool("ALISX_STAGE2_ALLOW_DESTRUCTIVE", False),
            require_destructive_confirmation=env_bool("ALISX_STAGE2_REQUIRE_DESTRUCTIVE_CONFIRMATION", True),
            destructive_confirmation_phrase=env_str("ALISX_STAGE2_DESTRUCTIVE_CONFIRMATION_PHRASE", "yes"),
            execute_unconfirmed=env_bool("ALISX_STAGE2_EXECUTE_UNCONFIRMED", False),
            max_endpoints=env_int("ALISX_STAGE2_MAX_ENDPOINTS", 5000),
            max_mutations_per_endpoint=env_int("ALISX_STAGE2_MAX_MUTATIONS_PER_ENDPOINT", 12),
            max_total_requests=env_int("ALISX_STAGE2_MAX_TOTAL_REQUESTS", 10000),
            rate_limit_rps=env_float("ALISX_STAGE2_RATE_LIMIT_RPS", 2.0),
            timeout_seconds=env_float("ALISX_STAGE2_TIMEOUT_SECONDS", 20.0),
            max_response_bytes=env_int("ALISX_STAGE2_MAX_RESPONSE_BYTES", 1048576),
            auto_adapt_rate=env_bool("ALISX_STAGE2_AUTO_ADAPT_RATE", True),
            retry_after_default_seconds=env_int("ALISX_STAGE2_RETRY_AFTER_DEFAULT_SECONDS", 60),
            workflow_setup_allowed_methods=_csv_upper("ALISX_STAGE2_WORKFLOW_SETUP_ALLOWED_METHODS", ["GET", "HEAD", "OPTIONS"]),
            sensitivity_oracle=env_bool("ALISX_STAGE2_SENSITIVITY_ORACLE", True),
            sensitivity_oracle_methods=_csv_upper("ALISX_STAGE2_SENSITIVITY_ORACLE_METHODS", ["GET"]),
            sensitivity_oracle_probe_value=env_str("ALISX_STAGE2_SENSITIVITY_ORACLE_PROBE_VALUE", "-999999999"),
            send_body_with_methods=_csv_upper("ALISX_STAGE2_SEND_BODY_WITH_METHODS", ["POST", "PUT", "PATCH", "DELETE"]),
            content_type_methods=_csv_upper("ALISX_STAGE2_CONTENT_TYPE_METHODS", ["POST", "PUT", "PATCH", "DELETE"]),
            csrf_ttl_seconds=env_int("ALISX_STAGE2_CSRF_TTL_SECONDS", 300),
            refresh_csrf_before_mutation=env_bool("ALISX_STAGE2_REFRESH_CSRF_BEFORE_MUTATION", True),
            csrf_refresh_method=env_str("ALISX_STAGE2_CSRF_REFRESH_METHOD", "GET").upper(),
            enable_id_substitution=env_bool("ALISX_STAGE2_ENABLE_ID_SUBSTITUTION", True),
            execute_id_substitution=env_bool("ALISX_STAGE2_EXECUTE_ID_SUBSTITUTION", True),
            enable_type_confusion=env_bool("ALISX_STAGE2_ENABLE_TYPE_CONFUSION", True),
            execute_type_confusion=env_bool("ALISX_STAGE2_EXECUTE_TYPE_CONFUSION", True),
            enable_param_presence=env_bool("ALISX_STAGE2_ENABLE_PARAM_PRESENCE", True),
            execute_param_presence=env_bool("ALISX_STAGE2_EXECUTE_PARAM_PRESENCE", True),
            enable_mass_assignment=env_bool("ALISX_STAGE2_ENABLE_MASS_ASSIGNMENT", True),
            execute_mass_assignment=env_bool("ALISX_STAGE2_EXECUTE_MASS_ASSIGNMENT", False),
            enable_graphql_probing=env_bool("ALISX_STAGE2_ENABLE_GRAPHQL_PROBING", True),
            execute_graphql_probing=env_bool("ALISX_STAGE2_EXECUTE_GRAPHQL_PROBING", False),
            enable_jwt_mutation=env_bool("ALISX_STAGE2_ENABLE_JWT_MUTATION", True),
            execute_jwt_mutation=env_bool("ALISX_STAGE2_EXECUTE_JWT_MUTATION", False),
            enable_bfla_path_variants=env_bool("ALISX_STAGE2_ENABLE_BFLA_PATH_VARIANTS", True),
            execute_bfla_path_variants=env_bool("ALISX_STAGE2_EXECUTE_BFLA_PATH_VARIANTS", False),
            enable_path_fuzzing=env_bool("ALISX_STAGE2_ENABLE_PATH_FUZZING", False),
            execute_path_fuzzing=env_bool("ALISX_STAGE2_EXECUTE_PATH_FUZZING", False),
            enable_auth_bypass_checks=env_bool("ALISX_STAGE2_ENABLE_AUTH_BYPASS_CHECKS", True),
            execute_auth_bypass_checks=env_bool("ALISX_STAGE2_EXECUTE_AUTH_BYPASS_CHECKS", True),
            auth_bypass_drop_headers=_csv_lower("ALISX_STAGE2_AUTH_BYPASS_DROP_HEADERS", ["cookie", "authorization", "x-csrf-token", "x-xsrf-token", "csrf-token", "x-requested-with"]),
            enable_param_pollution=env_bool("ALISX_STAGE2_ENABLE_PARAM_POLLUTION", True),
            execute_param_pollution=env_bool("ALISX_STAGE2_EXECUTE_PARAM_POLLUTION", True),
            param_pollution_values=env_csv("ALISX_STAGE2_PARAM_POLLUTION_VALUES", ["0", "1", "admin", "true", "false"]),
            enable_method_override=env_bool("ALISX_STAGE2_ENABLE_METHOD_OVERRIDE", True),
            execute_method_override=env_bool("ALISX_STAGE2_EXECUTE_METHOD_OVERRIDE", True),
            method_override_values=_csv_upper("ALISX_STAGE2_METHOD_OVERRIDE_VALUES", ["GET", "POST", "PUT", "PATCH", "DELETE"]),
            enable_cors_probe=env_bool("ALISX_STAGE2_ENABLE_CORS_PROBE", True),
            execute_cors_probe=env_bool("ALISX_STAGE2_EXECUTE_CORS_PROBE", True),
            cors_probe_origin=env_str("ALISX_STAGE2_CORS_PROBE_ORIGIN", "https://evil.example"),
            mutation_param_locations=_csv_lower("ALISX_STAGE2_MUTATION_PARAM_LOCATIONS", ["path", "query", "body", "json", "form"]),
            param_presence_locations=_csv_lower("ALISX_STAGE2_PARAM_PRESENCE_LOCATIONS", ["query", "body", "json", "form"]),
            mass_assignment_methods=_csv_upper("ALISX_STAGE2_MASS_ASSIGNMENT_METHODS", ["POST", "PUT", "PATCH"]),
            id_name_regex=env_str("ALISX_STAGE2_ID_NAME_REGEX", r"(^id$|_id$|Id$|uuid|guid|account|user|order|invoice|patient|profile|document|report)"),
            role_name_regex=env_str("ALISX_STAGE2_ROLE_NAME_REGEX", r"role|access.?level|permission|privilege|user.?type|account.?type|group|acl|scope"),
            id_candidates=env_csv("ALISX_STAGE2_ID_CANDIDATES", []),
            max_id_candidates=env_int("ALISX_STAGE2_MAX_ID_CANDIDATES", 5),
            max_type_confusion_values_per_param=env_int("ALISX_STAGE2_MAX_TYPE_CONFUSION_VALUES_PER_PARAM", 3),
            mass_assignment_fields=mass_fields,
            max_mass_assignment_fields=env_int("ALISX_STAGE2_MAX_MASS_ASSIGNMENT_FIELDS", 8),
            graphql_probe_queries=env_csv("ALISX_STAGE2_GRAPHQL_PROBE_QUERIES", []),
            enable_default_graphql_probe=env_bool("ALISX_STAGE2_ENABLE_DEFAULT_GRAPHQL_PROBE", True),
            default_graphql_probe_query=env_str("ALISX_STAGE2_DEFAULT_GRAPHQL_PROBE_QUERY", "query ALISXTypenameProbe { __typename }"),
            jwt_authorization_candidates=env_csv("ALISX_STAGE2_JWT_AUTHORIZATION_CANDIDATES", []),
            jwt_mutation_require_auth_evidence=env_bool("ALISX_STAGE2_JWT_MUTATION_REQUIRE_AUTH_EVIDENCE", True),
            graphql_endpoint_regex=env_str("ALISX_STAGE2_GRAPHQL_ENDPOINT_REGEX", r"/graphql$"),
            bfla_path_rewrites=rewrites,
            max_path_fuzz_candidates=env_int("ALISX_STAGE2_MAX_PATH_FUZZ_CANDIDATES", 1000),
            path_fuzz_max_seeds_per_endpoint=env_int("ALISX_STAGE2_PATH_FUZZ_MAX_SEEDS_PER_ENDPOINT", 5),
            time_anomaly_multiplier=env_float("ALISX_STAGE2_TIME_ANOMALY_MULTIPLIER", 5.0),
            time_anomaly_min_seconds=env_float("ALISX_STAGE2_TIME_ANOMALY_MIN_SECONDS", 5.0),
            success_statuses={int(x) for x in env_csv("ALISX_STAGE2_SUCCESS_STATUSES", ["200", "201", "202", "204", "206", "207", "301", "302", "304"])},
            access_denied_statuses={int(x) for x in env_csv("ALISX_STAGE2_ACCESS_DENIED_STATUSES", ["401", "403", "404"])},
            redact_secrets=env_bool("ALISX_STAGE2_REDACT_SECRETS", True),
            store_response_bodies=env_bool("ALISX_STAGE2_STORE_RESPONSE_BODIES", True),
            proof_replay_count=env_int("ALISX_STAGE2_PROOF_REPLAY_COUNT", 2),
            generate_poc=env_bool("ALISX_STAGE2_GENERATE_POC", True),
            poc_include_body_for_methods=_csv_upper("ALISX_STAGE2_POC_INCLUDE_BODY_FOR_METHODS", ["POST", "PUT", "PATCH", "DELETE"]),
            prioritize_security_targets=env_bool("ALISX_STAGE2_PRIORITIZE_SECURITY_TARGETS", True),
            skip_low_value_endpoints=env_bool("ALISX_STAGE2_SKIP_LOW_VALUE_ENDPOINTS", True),
            selector_min_score=env_int("ALISX_STAGE2_SELECTOR_MIN_SCORE", 200),
            selector_priority_keywords=_csv_lower("ALISX_STAGE2_SELECTOR_PRIORITY_KEYWORDS", [
                "api", "graphql", "account", "mijnomgeving", "myaccount", "subscription", "subscriptions", "abonnement",
                "webwinkel", "order", "invoice", "payment", "billing", "profile", "user", "customer",
                "settings", "admin", "session", "auth", "login", "token", "csrf", "complaint", "verhuisservice", "vakantieservice"
            ]),
            selector_depriority_keywords=_csv_lower("ALISX_STAGE2_SELECTOR_DEPRIORITY_KEYWORDS", [
                "images.", "image.", "img.", "static.", "statics.", "cdn.", "assets.", "media.",
                "gtm", "ads", "advertising", "tracking", "analytics", "pixel", "temptation",
                "nieuws", "sport", "show", "regio", "binnenland", "buitenland", "voetbal", "video",
                "podcast", "fun", "quiz", "weer", "tv-gids", "familieberichten"
            ]),
            selector_content_path_keywords=_csv_lower("ALISX_STAGE2_SELECTOR_CONTENT_PATH_KEYWORDS", [
                "/nieuws", "/sport", "/show", "/regio", "/binnenland", "/buitenland", "/voetbal",
                "/video", "/podcasts", "/fun", "/quiz", "/tv-gids", "/familieberichten", "/gezond",
                "/reizen", "/opinie", "/cultuur", "/auto", "/koken-en-eten"
            ]),
            selector_deprioritize_host_keywords=_csv_lower("ALISX_STAGE2_SELECTOR_DEPRIORITIZE_HOST_KEYWORDS", [
                "images.", "image.", "img.", "static.", "statics.", "cdn.", "assets.", "media.",
                "t.", "track.", "tracking.", "analytics.", "ads.", "adserver.", "advertising.", "temptation.", "gtm.", "tag.", "pixel."
            ]),
            selector_static_extensions=_csv_lower("ALISX_STAGE2_SELECTOR_STATIC_EXTENSIONS", [
                ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico", ".css", ".js", ".map",
                ".woff", ".woff2", ".ttf", ".otf", ".pdf", ".zip", ".gz", ".mp4", ".mp3"
            ]),
            selector_dedupe_similar_forms=env_bool("ALISX_STAGE2_SELECTOR_DEDUPE_SIMILAR_FORMS", True),
            selector_max_repeated_form_targets=env_int("ALISX_STAGE2_SELECTOR_MAX_REPEATED_FORM_TARGETS", 3),
            selector_app_page_form_penalty=env_int("ALISX_STAGE2_SELECTOR_APP_PAGE_FORM_PENALTY", 850),
            selector_article_penalty=env_int("ALISX_STAGE2_SELECTOR_ARTICLE_PENALTY", 1200),
        )

    def validate(self) -> None:
        if self.mode not in {"plan_only", "run"}:
            raise ValueError("ALISX_STAGE2_MODE must be plan_only or run")
        workflow_only = env_bool("ALISX_PROFESSIONAL_REAL_MATRIX_V9_ENABLED", False) and env_bool("ALISX_PRO_WORKFLOW_INGEST_ENABLED", True)
        if not self.context_path.exists() and not workflow_only:
            raise FileNotFoundError(f"Stage 1 context not found: {self.context_path}")
        if not self.allowed_hosts:
            raise ValueError("ALISX_ALLOWED_HOSTS must not be empty")
        if self.enable_network and self.mode == "run" and not self.confirm_authorized_target:
            raise ValueError("Set ALISX_STAGE2_CONFIRM_AUTHORIZED_TARGET=true before network execution")
        if self.max_total_requests < 1:
            raise ValueError("ALISX_STAGE2_MAX_TOTAL_REQUESTS must be positive")
        if self.max_mutations_per_endpoint < 0:
            raise ValueError("ALISX_STAGE2_MAX_MUTATIONS_PER_ENDPOINT must be non-negative")
        if self.rate_limit_rps <= 0:
            raise ValueError("ALISX_STAGE2_RATE_LIMIT_RPS must be positive")
        if not self.allowed_methods:
            raise ValueError("ALISX_STAGE2_ALLOWED_METHODS must not be empty")
