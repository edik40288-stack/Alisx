from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ALLOWED = {
    "alisx/core/runtime_matrix.py",
    "tests/architecture/test_single_runtime_matrix_authority.py",
}
FORBIDDEN_MARKERS = [
    "ALISX_NETWORK_ENABLED",
    "ALISX_LIVE_EXECUTION",
    "ALISX_ALLOW_HTTP_LIVE",
    "ALISX_ALLOW_BROWSER_LIVE",
    "ALISX_ALLOW_GRAPHQL_LIVE",
    "ALISX_ALLOW_RACE_LIVE",
    "ALISX_ALLOW_STATE_CHANGE",
    "ALISX_ALLOW_STATE_CHANGING_TESTS",
    "ALISX_AUTHORIZED_ACTIVE_MODE",
    "ALISX_FULL_LOCAL_EVIDENCE",
    "ALISX_ALLOW_RACE_TESTS",
    "ALISX_ALLOWED_DOMAINS",
    "ALISX_ALLOWED_SCHEMES",
    "ALISX_EXCLUDED_PATHS",
    "ALISX_ALLOWED_CDP_TARGETS",
    "ALISX_REQUIRE_EXPLICIT_SCOPE",
    "ALISX_MAX_REQUEST_RATE",
    "ALISX_ALLOW_DESTRUCTIVE",
    "DANGEROUS_TERMS",
    "DESTRUCTIVE_TERMS",
    "MONEY_TERMS",
    "KYC_TERMS",
    "PASSWORD_RESET_TERMS",
]


def test_runtime_matrix_is_only_boundary_authority():
    offenders: list[str] = []
    for base in [ROOT / "alisx", ROOT / "scripts", ROOT / "config", ROOT / ".env.example"]:
        paths = [base] if base.is_file() else list(base.rglob("*"))
        for path in paths:
            if not path.is_file() or path.suffix not in {".py", ".yaml", ".yml", ".env", ".example", ""}:
                continue
            rel = path.relative_to(ROOT).as_posix()
            if rel in ALLOWED:
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
            for marker in FORBIDDEN_MARKERS:
                if marker in text:
                    offenders.append(f"{rel}:{marker}")
    assert offenders == []
