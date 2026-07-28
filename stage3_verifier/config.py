from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse
import os


def _load_dotenv(path: str | Path = ".env") -> None:
    p = Path(path)
    if not p.exists():
        return
    for raw in p.read_text(encoding="utf-8-sig").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip().lstrip("\ufeff")
        val = val.strip().strip('"').strip("'")
        # The project-local .env is the source of truth for this run.
        os.environ[key] = val


def _bool(name: str, default: bool) -> bool:
    v = os.getenv(name)
    if v is None:
        return default
    return v.strip().lower() in {"1", "true", "yes", "y", "on"}


def _int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, str(default)))
    except ValueError:
        return default


def _float(name: str, default: float) -> float:
    try:
        return float(os.getenv(name, str(default)))
    except ValueError:
        return default


def _csv(name: str, default: list[str]) -> list[str]:
    v = os.getenv(name)
    if not v:
        return list(default)
    return [x.strip() for x in v.split(",") if x.strip()]


@dataclass
class Stage3Config:
    stage1_output_dir: Path = Path("out/stage1")
    stage2_output_dir: Path = Path("out/stage2")
    output_dir: Path = Path("out/stage3")
    allowed_hosts: list[str] = field(default_factory=list)

    proof_replay_count: int = 3
    proof_replay_delay_ms: int = 500
    isolation_mode: str = "session"  # session/browser/none
    require_isolation: bool = True

    auto_confirm_severity: list[str] = field(default_factory=lambda: ["critical", "high"])
    require_manual_review: list[str] = field(default_factory=list)

    race_enabled: bool = False
    race_parallel_requests: int = 10
    race_timeout_ms: int = 5000

    blind_injection_enabled: bool = False
    blind_injection_wait_sec: int = 5

    xss_validation_enabled: bool = False
    xss_wait_ms: int = 2000

    max_poc_size_kb: int = 100
    poc_include_secrets: bool = False
    poc_formats: list[str] = field(default_factory=lambda: ["curl", "python", "bash", "har"])

    max_findings: int = 0  # 0 = unlimited
    request_timeout_seconds: float = 30.0
    network_enabled: bool = True
    rate_limit_rps: float = 2.0
    auto_adapt_rate: bool = True
    stop_on_scope_violation: bool = True
    verify_manual_review_findings: bool = True

    @classmethod
    def from_env(cls, dotenv_path: str | Path = ".env") -> "Stage3Config":
        _load_dotenv(dotenv_path)
        cfg = cls(
            stage1_output_dir=Path(os.getenv("ALISX_STAGE1_OUTPUT_DIR", "out/stage1")),
            stage2_output_dir=Path(os.getenv("ALISX_STAGE2_OUTPUT_DIR", "out/stage2")),
            output_dir=Path(os.getenv("ALISX_STAGE3_OUTPUT_DIR", "out/stage3")),
            allowed_hosts=_csv("ALISX_ALLOWED_HOSTS", []),
            proof_replay_count=_int("ALISX_STAGE3_PROOF_REPLAY_COUNT", 3),
            proof_replay_delay_ms=_int("ALISX_STAGE3_PROOF_REPLAY_DELAY_MS", 500),
            isolation_mode=os.getenv("ALISX_STAGE3_ISOLATION_MODE", "session").strip().lower(),
            require_isolation=_bool("ALISX_STAGE3_REQUIRE_ISOLATION", True),
            auto_confirm_severity=_csv("ALISX_STAGE3_AUTO_CONFIRM_SEVERITY", ["critical", "high"]),
            require_manual_review=_csv("ALISX_STAGE3_REQUIRE_MANUAL_REVIEW", []),
            race_enabled=_bool("ALISX_STAGE3_ENABLE_RACE_DETECTION", False),
            race_parallel_requests=_int("ALISX_STAGE3_RACE_PARALLEL_REQUESTS", 10),
            race_timeout_ms=_int("ALISX_STAGE3_RACE_TIMEOUT_MS", 5000),
            blind_injection_enabled=_bool("ALISX_STAGE3_ENABLE_BLIND_INJECTION", False),
            blind_injection_wait_sec=_int("ALISX_STAGE3_BLIND_INJECTION_WAIT_SEC", 5),
            xss_validation_enabled=_bool("ALISX_STAGE3_ENABLE_XSS_VALIDATION", False),
            xss_wait_ms=_int("ALISX_STAGE3_XSS_WAIT_MS", 2000),
            max_poc_size_kb=_int("ALISX_STAGE3_MAX_POC_SIZE_KB", 100),
            poc_include_secrets=_bool("ALISX_STAGE3_POC_INCLUDE_SECRETS", False),
            poc_formats=_csv("ALISX_STAGE3_POC_FORMATS", ["curl", "python", "bash", "har"]),
            max_findings=_int("ALISX_STAGE3_MAX_FINDINGS", 0),
            request_timeout_seconds=_float("ALISX_STAGE3_REQUEST_TIMEOUT_SECONDS", 30.0),
            network_enabled=_bool("ALISX_STAGE3_ENABLE_NETWORK", True),
            rate_limit_rps=_float("ALISX_STAGE3_RATE_LIMIT_RPS", 2.0),
            auto_adapt_rate=_bool("ALISX_STAGE3_AUTO_ADAPT_RATE", True),
            stop_on_scope_violation=_bool("ALISX_STAGE3_STOP_ON_SCOPE_VIOLATION", True),
            verify_manual_review_findings=_bool("ALISX_STAGE3_VERIFY_MANUAL_REVIEW_FINDINGS", True),
        )
        cfg.validate()
        return cfg

    def validate(self) -> None:
        if self.proof_replay_count < 1:
            raise ValueError("ALISX_STAGE3_PROOF_REPLAY_COUNT must be >= 1")
        if self.isolation_mode not in {"session", "browser", "none"}:
            raise ValueError("ALISX_STAGE3_ISOLATION_MODE must be session/browser/none")
        if self.require_isolation and self.isolation_mode == "none":
            raise ValueError("Isolation is required, but ALISX_STAGE3_ISOLATION_MODE=none")
        if self.rate_limit_rps <= 0:
            raise ValueError("ALISX_STAGE3_RATE_LIMIT_RPS must be > 0")
        if not self.allowed_hosts:
            target = os.getenv("ALISX_TARGET_URL", "")
            if target:
                host = urlparse(target).hostname
                if host:
                    self.allowed_hosts = [host]
        if not self.allowed_hosts:
            raise ValueError("ALISX_ALLOWED_HOSTS or ALISX_TARGET_URL is required")

    def ensure_output_dir(self) -> None:
        self.output_dir.mkdir(parents=True, exist_ok=True)
