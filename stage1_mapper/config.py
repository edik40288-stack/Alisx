from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

from .env import env_bool, env_csv, env_int, env_str, load_dotenv
from .errors import SafetyGateError


DEFAULT_STATIC_EXTENSIONS = (
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico",
    ".woff", ".woff2", ".ttf", ".otf", ".eot", ".css", ".map",
    ".mp4", ".mp3", ".avi", ".mov", ".pdf", ".zip", ".gz",
)


@dataclass(slots=True)
class MapperConfig:
    target_url: str
    allowed_hosts: list[str]
    chrome_debug_url: str = "http://127.0.0.1:9222"
    output_dir: str = "out/stage1"
    auth_success_url_patterns: list[str] = field(default_factory=lambda: [
        "/api/login", "/login", "/oauth/callback", "/auth/callback", "/graphql"
    ])
    auth_success_statuses: list[int] = field(default_factory=lambda: [200, 201, 204, 302, 303])
    login_operation_names: list[str] = field(default_factory=lambda: ["login", "signin", "signIn", "authenticate"])
    workers: int = 2
    max_pages: int = 120
    max_depth: int = 4
    max_clicks_per_page: int = 25
    crawl_delay_ms: int = 150
    navigation_timeout_ms: int = 20000
    headless: bool = True
    crawl_browser_mode: str = "attached"  # attached | isolated
    crawl_strategy: str = "hybrid_bfs_dfs"
    interaction_mode: str = "safe"  # safe | disabled | aggressive
    include_graphql_introspection: bool = True
    static_extensions: list[str] = field(default_factory=lambda: list(DEFAULT_STATIC_EXTENSIONS))
    redis_url: str | None = None
    export_session_secrets: bool = True
    scope_discovery: bool = True
    record_out_of_scope_candidates: bool = True
    follow_discovered_allowed_hosts: bool = True
    max_scope_candidates: int = 5000
    session_file: str = ""

    resume: bool = True
    max_pages_per_template: int = 5
    max_tasks_per_pattern: int = 25
    max_seconds_per_pattern: int = 300
    infinite_scroll: bool = True
    max_scroll_iterations: int = 5
    capture_indexed_db: bool = True
    capture_service_worker_cache: bool = True
    capture_websocket_auth: bool = True
    csrf_ttl_seconds: int = 300
    auth_stability_wait_ms: int = 5000
    auth_stability_sample_ms: int = 1000
    enable_path_fuzzing: bool = False
    max_path_fuzz_candidates: int = 1000

    # Stage-1 crawl gating is controlled only by .env.
    # These flags do NOT remove nodes from the graph: they decide only whether
    # Stage 1 should browser-goto a discovered surface. Static/adtech/API nodes
    # are still recorded for Stage 2; they are not wasted as page crawls unless enabled.
    crawl_captured_endpoints: bool = False
    crawl_api_endpoints_as_pages: bool = False
    crawl_graphql_endpoints_as_pages: bool = False
    crawl_js_bundles_as_pages: bool = False
    crawl_static_assets_as_pages: bool = False
    crawl_auth_boundaries_as_pages: bool = False
    crawl_assetlike_hosts_as_pages: bool = False
    crawl_authlike_hosts_as_pages: bool = False
    log_crawl_skips: bool = True
    assetlike_host_keywords: list[str] = field(default_factory=lambda: [
        'images.', 'image.', 'img.', 'static.', 'statics.', 'cdn.', 'assets.', 'media.',
        't.', 'track.', 'tracking.', 'analytics.', 'ads.', 'adserver.', 'advertising.',
        'temptation.', 'gtm.', 'tag.', 'pixel.'
    ])
    authlike_host_keywords: list[str] = field(default_factory=lambda: [
        'login.', 'sso.', 'auth.'
    ])
    crawl_content_pages_as_pages: bool = False
    security_path_keywords: list[str] = field(default_factory=lambda: [
        'api', 'graphql', 'account', 'mijnomgeving', 'myaccount', 'abonnement', 'subscription',
        'webwinkel', 'order', 'invoice', 'payment', 'billing', 'profile', 'user', 'customer',
        'settings', 'admin', 'session', 'auth', 'login', 'token', 'csrf', 'complaint',
        'verhuisservice', 'vakantieservice', 'bezorgservice'
    ])
    content_path_keywords: list[str] = field(default_factory=lambda: [
        '/nieuws', '/sport', '/show', '/regio', '/binnenland', '/buitenland', '/voetbal',
        '/video', '/podcasts', '/fun', '/quiz', '/tv-gids', '/familieberichten', '/gezond',
        '/reizen', '/opinie', '/cultuur', '/auto', '/koken-en-eten', '/112-'
    ])

    @property
    def target_origin(self) -> str:
        parsed = urlparse(self.target_url)
        return f"{parsed.scheme}://{parsed.netloc}"

    @property
    def target_host(self) -> str:
        return urlparse(self.target_url).hostname or ""

    @staticmethod
    def from_env(dotenv_path: str | Path = ".env") -> "MapperConfig":
        load_dotenv(dotenv_path)
        target = env_str("ALISX_TARGET_URL", "").strip()
        allowed = env_csv("ALISX_ALLOWED_HOSTS", [])
        cfg = MapperConfig(
            target_url=target,
            allowed_hosts=allowed,
            chrome_debug_url=env_str("ALISX_CHROME_DEBUG_URL", "http://127.0.0.1:9222"),
            output_dir=env_str("ALISX_STAGE1_OUTPUT_DIR", "out/stage1"),
            workers=env_int("ALISX_STAGE1_WORKERS", 2),
            max_pages=env_int("ALISX_STAGE1_MAX_PAGES", 120),
            max_depth=env_int("ALISX_STAGE1_MAX_DEPTH", 4),
            max_clicks_per_page=env_int("ALISX_STAGE1_MAX_CLICKS_PER_PAGE", 25),
            crawl_delay_ms=env_int("ALISX_STAGE1_CRAWL_DELAY_MS", 150),
            navigation_timeout_ms=env_int("ALISX_STAGE1_NAVIGATION_TIMEOUT_MS", 20000),
            headless=env_bool("ALISX_STAGE1_HEADLESS", True),
            crawl_browser_mode=env_str("ALISX_STAGE1_BROWSER_MODE", "attached").lower(),
            interaction_mode=env_str("ALISX_STAGE1_INTERACTION_MODE", "safe").lower(),
            include_graphql_introspection=env_bool("ALISX_STAGE1_GRAPHQL_INTROSPECTION", True),
            export_session_secrets=env_bool("ALISX_STAGE1_EXPORT_SESSION_SECRETS", True),
            scope_discovery=env_bool("ALISX_STAGE1_SCOPE_DISCOVERY", True),
            record_out_of_scope_candidates=env_bool("ALISX_STAGE1_RECORD_OUT_OF_SCOPE_CANDIDATES", True),
            follow_discovered_allowed_hosts=env_bool("ALISX_STAGE1_FOLLOW_DISCOVERED_ALLOWED_HOSTS", True),
            max_scope_candidates=env_int("ALISX_STAGE1_MAX_SCOPE_CANDIDATES", 5000),
            session_file=env_str("ALISX_STAGE1_SESSION_FILE", ""),
            redis_url=env_str("ALISX_REDIS_URL", "") or None,
            resume=env_bool("ALISX_STAGE1_RESUME", True),
            max_pages_per_template=env_int("ALISX_STAGE1_MAX_PAGES_PER_TEMPLATE", 5),
            max_tasks_per_pattern=env_int("ALISX_STAGE1_MAX_TASKS_PER_PATTERN", 25),
            max_seconds_per_pattern=env_int("ALISX_STAGE1_MAX_SECONDS_PER_PATTERN", 300),
            infinite_scroll=env_bool("ALISX_STAGE1_INFINITE_SCROLL", True),
            max_scroll_iterations=env_int("ALISX_STAGE1_MAX_SCROLL_ITERATIONS", 5),
            capture_indexed_db=env_bool("ALISX_STAGE1_CAPTURE_INDEXED_DB", True),
            capture_service_worker_cache=env_bool("ALISX_STAGE1_CAPTURE_SERVICE_WORKER_CACHE", True),
            capture_websocket_auth=env_bool("ALISX_STAGE1_CAPTURE_WEBSOCKET_AUTH", True),
            csrf_ttl_seconds=env_int("ALISX_STAGE1_CSRF_TTL_SECONDS", 300),
            auth_stability_wait_ms=env_int("ALISX_STAGE1_AUTH_STABILITY_WAIT_MS", 5000),
            auth_stability_sample_ms=env_int("ALISX_STAGE1_AUTH_STABILITY_SAMPLE_MS", 1000),
            enable_path_fuzzing=env_bool("ALISX_STAGE1_ENABLE_PATH_FUZZING", False),
            max_path_fuzz_candidates=env_int("ALISX_STAGE1_MAX_PATH_FUZZ_CANDIDATES", 1000),
            crawl_captured_endpoints=env_bool("ALISX_STAGE1_CRAWL_CAPTURED_ENDPOINTS", False),
            crawl_api_endpoints_as_pages=env_bool("ALISX_STAGE1_CRAWL_API_ENDPOINTS_AS_PAGES", False),
            crawl_graphql_endpoints_as_pages=env_bool("ALISX_STAGE1_CRAWL_GRAPHQL_ENDPOINTS_AS_PAGES", False),
            crawl_js_bundles_as_pages=env_bool("ALISX_STAGE1_CRAWL_JS_BUNDLES_AS_PAGES", False),
            crawl_static_assets_as_pages=env_bool("ALISX_STAGE1_CRAWL_STATIC_ASSETS_AS_PAGES", False),
            crawl_auth_boundaries_as_pages=env_bool("ALISX_STAGE1_CRAWL_AUTH_BOUNDARIES_AS_PAGES", False),
            crawl_assetlike_hosts_as_pages=env_bool("ALISX_STAGE1_CRAWL_ASSETLIKE_HOSTS_AS_PAGES", False),
            crawl_authlike_hosts_as_pages=env_bool("ALISX_STAGE1_CRAWL_AUTHLIKE_HOSTS_AS_PAGES", False),
            log_crawl_skips=env_bool("ALISX_STAGE1_LOG_CRAWL_SKIPS", True),
            assetlike_host_keywords=env_csv("ALISX_STAGE1_ASSETLIKE_HOST_KEYWORDS", [
                'images.', 'image.', 'img.', 'static.', 'statics.', 'cdn.', 'assets.', 'media.',
                't.', 'track.', 'tracking.', 'analytics.', 'ads.', 'adserver.', 'advertising.',
                'temptation.', 'gtm.', 'tag.', 'pixel.'
            ]),
            authlike_host_keywords=env_csv("ALISX_STAGE1_AUTHLIKE_HOST_KEYWORDS", ['login.', 'sso.', 'auth.']),
            crawl_content_pages_as_pages=env_bool("ALISX_STAGE1_CRAWL_CONTENT_PAGES_AS_PAGES", False),
            security_path_keywords=env_csv("ALISX_STAGE1_SECURITY_PATH_KEYWORDS", [
                'api', 'graphql', 'account', 'mijnomgeving', 'myaccount', 'abonnement', 'subscription',
                'webwinkel', 'order', 'invoice', 'payment', 'billing', 'profile', 'user', 'customer',
                'settings', 'admin', 'session', 'auth', 'login', 'token', 'csrf', 'complaint',
                'verhuisservice', 'vakantieservice', 'bezorgservice'
            ]),
            content_path_keywords=env_csv("ALISX_STAGE1_CONTENT_PATH_KEYWORDS", [
                '/nieuws', '/sport', '/show', '/regio', '/binnenland', '/buitenland', '/voetbal',
                '/video', '/podcasts', '/fun', '/quiz', '/tv-gids', '/familieberichten', '/gezond',
                '/reizen', '/opinie', '/cultuur', '/auto', '/koken-en-eten', '/112-'
            ]),
        )
        cfg.validate()
        return cfg

    def validate(self) -> None:
        parsed = urlparse(self.target_url)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            raise ValueError("ALISX_TARGET_URL must be an absolute http(s) URL")
        if not self.allowed_hosts:
            raise SafetyGateError("ALISX_ALLOWED_HOSTS is required; mapper will not run without explicit authorization boundary")
        host = parsed.hostname or ""
        if not self.host_allowed(host):
            raise SafetyGateError(f"target host {host!r} is outside ALISX_ALLOWED_HOSTS={self.allowed_hosts!r}")
        if self.workers < 1 or self.workers > 8:
            raise ValueError("ALISX_STAGE1_WORKERS must be in range 1..8")
        if self.max_pages < 1:
            raise ValueError("ALISX_STAGE1_MAX_PAGES must be >= 1")
        if self.max_pages_per_template < 1:
            raise ValueError("ALISX_STAGE1_MAX_PAGES_PER_TEMPLATE must be >= 1")
        if self.max_tasks_per_pattern < 1:
            raise ValueError("ALISX_STAGE1_MAX_TASKS_PER_PATTERN must be >= 1")
        if self.max_depth < 0:
            raise ValueError("ALISX_STAGE1_MAX_DEPTH must be >= 0")
        if self.interaction_mode not in {"safe", "disabled", "aggressive"}:
            raise ValueError("ALISX_STAGE1_INTERACTION_MODE must be safe, disabled, or aggressive")
        if self.crawl_browser_mode not in {"attached", "isolated"}:
            raise ValueError("ALISX_STAGE1_BROWSER_MODE must be attached or isolated")

    def host_allowed(self, host: str) -> bool:
        host = (host or "").lower().strip(".")
        for raw in self.allowed_hosts:
            allowed = raw.lower().strip()
            if not allowed:
                continue
            if allowed.startswith("*."):
                suffix = allowed[1:]  # .example.com
                if host.endswith(suffix):
                    return True
            if host == allowed or host.endswith("." + allowed):
                return True
        return False

    def is_allowed_url(self, url: str) -> bool:
        parsed = urlparse(url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            return False
        return self.host_allowed(parsed.hostname)
