from __future__ import annotations

"""Central env-governed runtime policy for ALIS X.

ALISX_LAB_MAX_POWER is the single switch for runtime safety behavior.
When true, safety/rate/path/browser/graphql/workflow soft guards must not
block local polygon execution. When false, the conservative policy applies.
"""

import os
from dataclasses import asdict, dataclass
from pathlib import Path
import json

TRUTHY = {"1", "true", "yes", "on", "y"}
FALSY = {"0", "false", "no", "off", "n"}


def running_under_pytest() -> bool:
    return bool(os.environ.get("PYTEST_CURRENT_TEST") or os.environ.get("PYTEST_VERSION") or any("pytest" in str(arg).lower() for arg in __import__("sys").argv))


def lab_max_power_enabled() -> bool:
    raw = os.getenv("ALISX_LAB_MAX_POWER")
    if raw is None:
        raw = env_file_value("ALISX_LAB_MAX_POWER")
    return str(raw or "").strip().lower() in TRUTHY



def _exact_env_file_value(key: str) -> str | None:
    if running_under_pytest():
        return None
    try:
        for candidate in _dotenv_candidates():
            if not candidate.exists() or not candidate.is_file():
                continue
            for line in candidate.read_text(encoding="utf-8", errors="ignore").splitlines():
                raw = line.strip()
                if not raw or raw.startswith("#") or "=" not in raw:
                    continue
                name, value = raw.split("=", 1)
                if name.strip() == key:
                    return value.strip().strip('"').strip("'")
    except Exception:
        return None
    return None


def env_target_url() -> str:
    """Single source of truth for the live target.

    Only the exact `ALISX_TARGET_URL` key is accepted from process env or `.env`.
    Generic names such as TARGET, TARGET_URL or BASE_URL are ignored because
    CI/container shells often set them for unrelated infrastructure. CLI flags,
    profiles, seed data, previous captures and hard-coded defaults must not
    choose the live target.
    """
    raw = os.environ.get("ALISX_TARGET_URL")
    if raw is None:
        raw = _exact_env_file_value("ALISX_TARGET_URL")
    val = str(raw or "").strip()
    if not val:
        return ""
    if not val.startswith(("http://", "https://")):
        val = "http://" + val
    return val.rstrip("/")



def env_target_canonical_url() -> str:
    """Optional operator-supplied canonical target after an authorized move.

    The live root is still ALISX_TARGET_URL.  This value only expands the
    allowed first-party host set when the original target has moved and the
    operator already knows the new canonical URL.
    """
    raw = os.environ.get("ALISX_TARGET_CANONICAL_URL")
    if raw is None:
        raw = _exact_env_file_value("ALISX_TARGET_CANONICAL_URL")
    val = str(raw or "").strip()
    if not val:
        return ""
    if not val.startswith(("http://", "https://")):
        val = "http://" + val
    return val.rstrip("/")


def env_target_redirect_hosts() -> set[str]:
    """Hosts explicitly accepted as target redirects.

    Sources are intentionally narrow:
    - ALISX_TARGET_REDIRECT_HOSTS / ALISX_TARGET_MOVED_HOSTS in env/.env;
    - data/reports/TARGET_REDIRECT_SCOPE.json written by bootstrap after it
      observes a redirect from ALISX_TARGET_URL.

    Generic TARGET/BASE_URL names are never used.
    """
    hosts: set[str] = set()
    raw = (
        os.getenv("ALISX_TARGET_REDIRECT_HOSTS")
        or _exact_env_file_value("ALISX_TARGET_REDIRECT_HOSTS")
        or os.getenv("ALISX_TARGET_MOVED_HOSTS")
        or _exact_env_file_value("ALISX_TARGET_MOVED_HOSTS")
        or ""
    )
    for item in str(raw).split(","):
        h = _host_from_url(item) or item.strip().lower().strip("[]")
        if h:
            hosts.add(h)
    report_roots = [Path(os.getenv("ALISX_REPORTS_DIR", "data/reports")), Path("data/reports"), Path("reports")]
    seen_paths: set[Path] = set()
    for candidate in [root / "TARGET_REDIRECT_SCOPE.json" for root in report_roots]:
        if candidate in seen_paths:
            continue
        seen_paths.add(candidate)
        try:
            if not candidate.exists():
                continue
            data = json.loads(candidate.read_text(encoding="utf-8"))
            values = []
            if isinstance(data, dict):
                values.extend(data.get("allowed_redirect_hosts") or [])
                values.extend(data.get("redirect_hosts") or [])
                if data.get("final_url"):
                    values.append(data.get("final_url"))
            elif isinstance(data, list):
                values.extend(data)
            for value in values:
                h = _host_from_url(str(value)) or str(value).strip().lower().strip("[]")
                if h:
                    hosts.add(h)
        except Exception:
            continue
    return hosts

def _dotenv_candidates() -> list[Path]:
    here = Path(__file__).resolve()
    return [parent / ".env" for parent in here.parents[:8]]

def env_file_value(key: str) -> str | None:
    if running_under_pytest():
        return None
    names = set(_names(key))
    try:
        for candidate in _dotenv_candidates():
            if not candidate.exists() or not candidate.is_file():
                continue
            for line in candidate.read_text(encoding="utf-8", errors="ignore").splitlines():
                raw = line.strip()
                if not raw or raw.startswith("#") or "=" not in raw:
                    continue
                name, value = raw.split("=", 1)
                if name.strip() in names:
                    return value.strip().strip('"').strip("'")
    except Exception:
        return None
    return None

ALIASES: dict[str, tuple[str, ...]] = {
    "PRESSURE_HUNT": ("ALISX_PRESSURE_HUNT", "PRESSURE_HUNT", "AGGRESSIVE_UNTIL_BOUNDARY", "ALISX_AGGRESSIVE_UNTIL_BOUNDARY"),
    "HARD_BOUNDARY_ONLY": ("ALISX_HARD_BOUNDARY_ONLY", "HARD_BOUNDARY_ONLY"),
    "SOFT_RISK_BYPASS": ("ALISX_SOFT_RISK_BYPASS", "SOFT_RISK_BYPASS"),
    "PRE_BOUNDARY_PRESSURE": ("ALISX_PRE_BOUNDARY_PRESSURE", "PRE_BOUNDARY_PRESSURE"),
    "ALLOW_PAGE_RELOAD": ("ALISX_ALLOW_PAGE_RELOAD", "ALLOW_PAGE_RELOAD", "ALLOW_F5", "ALISX_ALLOW_F5"),
    "HUMAN_PACE": ("ALISX_HUMAN_PACE", "HUMAN_PACE"),
    "HUMAN_PACE_PROFILE": ("ALISX_HUMAN_PACE_PROFILE", "HUMAN_PACE_PROFILE"),
    "SAFE_READ_ONLY_FIRST": ("ALISX_SAFE_READ_ONLY_FIRST", "SAFE_READ_ONLY_FIRST"),
    "TASK_RUNNER_GUARDED": ("ALISX_TASK_RUNNER_GUARDED", "TASK_RUNNER_GUARDED"),
    "STOP_ON_WAF": ("ALISX_STOP_ON_WAF", "STOP_ON_WAF"),
    "RUN_HEAVY_SIX_CYCLES": ("ALISX_RUN_HEAVY_SIX_CYCLES", "RUN_HEAVY_SIX_CYCLES"),
}


def _names(key: str) -> tuple[str, ...]:
    if key in ALIASES:
        return ALIASES[key]
    if key.startswith("ALISX_"):
        return (key, key[6:])
    return ("ALISX_" + key, key)


def env_raw(key: str, default: str | None = None) -> str | None:
    for name in _names(key):
        if name in os.environ:
            return os.environ.get(name)
    file_value = env_file_value(key)
    return default if file_value is None else file_value


def env_bool(key: str, default: bool = False) -> bool:
    raw = env_raw(key)
    if raw is None:
        return default
    val = str(raw).strip().lower()
    if val in TRUTHY:
        return True
    if val in FALSY:
        return False
    return default


def env_int(key: str, default: int) -> int:
    raw = env_raw(key)
    if raw is None or str(raw).strip() == "":
        return default
    try:
        return int(str(raw).strip())
    except Exception:
        return default


def env_str(key: str, default: str = "") -> str:
    raw = env_raw(key)
    return default if raw is None else str(raw)


@dataclass(frozen=True)
class RuntimePolicy:
    pressure_hunt: bool
    hard_boundary_only: bool
    soft_risk_bypass: bool
    pre_boundary_pressure: bool
    safe_read_only_first: bool
    human_pace_enabled: bool
    human_pace_profile: str
    min_delay_ms: int
    max_delay_ms: int
    settle_ms: int
    max_actions_per_role: int
    max_route_errors_per_role: int
    max_404_per_role: int
    max_same_family_actions: int
    allow_page_reload: bool
    guarded_execution: bool
    stop_on_waf: bool
    run_heavy_six_cycles: bool
    hardcoded_boundary_stops: tuple[str, ...]

    @classmethod
    def from_env(cls) -> "RuntimePolicy":
        lab = lab_max_power_enabled()
        pressure = True if lab else (env_bool("PRESSURE_HUNT", False) or env_bool("HARD_BOUNDARY_ONLY", False))
        hard_boundary = False if lab else env_bool("HARD_BOUNDARY_ONLY", True)
        profile_default = "careful" if lab else ("pressure" if pressure else "normal")
        profile = env_str("HUMAN_PACE_PROFILE", profile_default).strip().lower() or profile_default
        defaults = {
            "pressure": (900, 2600, 1500, 80, 12, 6, 20),
            "normal": (900, 2600, 1500, 40, 8, 5, 16),
            "careful": (1800, 5200, 2500, 18, 3, 2, 4),
            "slow": (3000, 9000, 4200, 12, 2, 1, 3),
            "observe": (5000, 12000, 6000, 8, 1, 1, 2),
        }.get(profile, (900, 2600, 1500, 80, 12, 6, 20) if pressure else (1800, 5200, 2500, 18, 3, 2, 4))
        return cls(
            pressure_hunt=pressure,
            hard_boundary_only=hard_boundary,
            soft_risk_bypass=env_bool("SOFT_RISK_BYPASS", pressure),
            pre_boundary_pressure=env_bool("PRE_BOUNDARY_PRESSURE", pressure),
            safe_read_only_first=False if lab else env_bool("SAFE_READ_ONLY_FIRST", True),
            human_pace_enabled=env_bool("HUMAN_PACE", True),
            human_pace_profile=profile,
            min_delay_ms=env_int("HUMAN_PACE_MIN_DELAY_MS", env_int("ALISX_HUMAN_PACE_MIN_DELAY_MS", defaults[0])),
            max_delay_ms=env_int("HUMAN_PACE_MAX_DELAY_MS", env_int("ALISX_HUMAN_PACE_MAX_DELAY_MS", defaults[1])),
            settle_ms=env_int("HUMAN_PACE_SETTLE_MS", env_int("ALISX_HUMAN_PACE_SETTLE_MS", defaults[2])),
            max_actions_per_role=env_int("HUMAN_PACE_MAX_ACTIONS_PER_ROLE", env_int("ALISX_HUMAN_PACE_MAX_ACTIONS_PER_ROLE", defaults[3])),
            max_route_errors_per_role=env_int("HUMAN_PACE_MAX_ROUTE_ERRORS_PER_ROLE", env_int("ALISX_HUMAN_PACE_MAX_ROUTE_ERRORS_PER_ROLE", defaults[4])),
            max_404_per_role=env_int("HUMAN_PACE_MAX_404_PER_ROLE", env_int("ALISX_HUMAN_PACE_MAX_404_PER_ROLE", defaults[5])),
            max_same_family_actions=env_int("HUMAN_PACE_MAX_SAME_FAMILY_ACTIONS", env_int("ALISX_HUMAN_PACE_MAX_SAME_FAMILY_ACTIONS", defaults[6])),
            allow_page_reload=True if lab else env_bool("ALLOW_PAGE_RELOAD", False),
            # In Pressure Hunt, guarded means "execute with proof controls".
            # .env may still set TASK_RUNNER_GUARDED=false from older builds;
            # that must not silently park all strong checks. Only explicit
            # non-pressure/observe profiles can disable guarded execution.
            guarded_execution=True if lab else (True if pressure else env_bool("TASK_RUNNER_GUARDED", True)),
            stop_on_waf=env_bool("STOP_ON_WAF", True),
            run_heavy_six_cycles=env_bool("RUN_HEAVY_SIX_CYCLES", False),
            hardcoded_boundary_stops=() if lab else (
                "foreign_private_data_extraction",
                "money_movement_or_payout",
                "destructive_or_irreversible_confirmation",
                "bulk_enumeration_or_mass_extraction",
            ),
        )

    def write_report(self, reports_dir: str | Path = "data/reports") -> None:
        rd = Path(reports_dir); rd.mkdir(parents=True, exist_ok=True)
        data = asdict(self)
        (rd / "ENV_RUNTIME_POLICY.json").write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
        lines = ["# ALIS X — Env Runtime Policy", "", "Runtime safety is governed by ALISX_LAB_MAX_POWER. When true, safety/rate/path/browser/graphql/workflow soft guards are bypassed for the selected lab target.", ""]
        lines += [f"- {k}: **{v}**" for k, v in data.items()]
        (rd / "ENV_RUNTIME_POLICY.md").write_text("\n".join(lines), encoding="utf-8")


def runtime_policy() -> RuntimePolicy:
    return RuntimePolicy.from_env()


def _host_from_url(value: str) -> str:
    try:
        from urllib.parse import urlparse
        return (urlparse(str(value or "")).hostname or "").lower().strip("[]")
    except Exception:
        return ""


def _is_local_or_docker_lab_host(host: str) -> bool:
    h = (host or "").lower().strip("[]")
    return bool(h) and (h in {"localhost", "127.0.0.1", "::1"} or h.startswith("127.") or "." not in h)



def _registrable_domain(host: str) -> str:
    """Small dependency-free registrable-domain approximation for runtime scope.

    This is deliberately conservative: it only helps LAB_MAX_POWER keep first-party
    API subdomains connected to ALISX_TARGET_URL. It is not used when max power is
    off.
    """
    h = (host or "").lower().strip(".[]")
    if not h or _is_local_or_docker_lab_host(h):
        return h
    parts = [p for p in h.split(".") if p]
    if len(parts) < 2:
        return h
    return ".".join(parts[-2:])


def env_target_hosts() -> set[str]:
    """Hosts that belong to the selected target.

    ALISX_TARGET_URL remains the root source of truth.  The allowed host set is
    derived from it plus explicit/observed first-party target moves:
    ALISX_TARGET_SUBDOMAINS, ALISX_TARGET_CANONICAL_URL and redirect hosts
    captured from the original target.
    """
    hosts: set[str] = set()
    for value in (env_target_url(), env_target_canonical_url()):
        h = _host_from_url(value)
        if h:
            hosts.add(h)
    raw = os.getenv("ALISX_TARGET_SUBDOMAINS") or env_file_value("ALISX_TARGET_SUBDOMAINS") or ""
    for item in str(raw).replace(";", ",").split(","):
        h = _host_from_url(item) or item.strip().lower().strip("[]")
        if h:
            hosts.add(h)
    hosts.update(env_target_redirect_hosts())
    try:
        from alisx.core.api_scope import env_discovered_api_hosts
        hosts.update(env_discovered_api_hosts())
    except Exception:
        pass
    return hosts

def env_host_allowed_for_target(host: str) -> bool:
    h = (host or "").lower().strip("[]")
    if not h:
        return False
    target_hosts = env_target_hosts()
    if h in target_hosts:
        return True
    if _is_local_or_docker_lab_host(h):
        return True
    target_host = _host_from_url(env_target_url())
    if not target_host:
        return False
    allow_subdomains = env_bool("ALLOW_TARGET_SUBDOMAINS", True)
    if allow_subdomains and _registrable_domain(h) == _registrable_domain(target_host):
        return True
    return False

def lab_force_live_for_url(url: str) -> bool:
    """True only when LAB_MAX_POWER should override dry-run for a concrete URL.

LAB_MAX_POWER is meant for authorized local/polygon execution. It must not turn
unit-test fixture domains or unrelated public hosts into live traffic simply
through a global .env flag. Localhost/docker service names are allowed; an
explicit ALISX_TARGET_URL host is also allowed.
    """
    if not lab_max_power_enabled():
        return False
    host = _host_from_url(url)
    if not host:
        return False
    if _is_local_or_docker_lab_host(host):
        return True
    return env_host_allowed_for_target(host)
