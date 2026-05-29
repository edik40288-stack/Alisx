from __future__ import annotations

"""Startup cleanup for ALISX runtime artifacts.

The project writes a lot of per-run data under data/.  Old captures, reports,
proofs and runtime state must not bleed into the next local lab run.  This
module removes only generated runtime artifacts and keeps static knowledge,
seed data and project configuration intact.
"""

import os
import shutil
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Iterable

TRUTHY = {"1", "true", "yes", "on"}
FALSY = {"0", "false", "no", "off"}

# Runtime/generated data.  These are safe to rebuild on every launch.
DEFAULT_CLEAN_DIRS = (
    "data/input",
    "data/reports",
    "data/evidence",
    "data/proofs",
    "data/runtime",
    "data/captures",
    "data/browser_profiles",
    "data/cache",
    "data/tmp",
    "data/state",
    "captures",
    "private_evidence",
)

# Static/reference data that must survive cleanup even if someone passes a
# broad data/ path through env.
PROTECTED_DIRS = (
    ".git",
    "alisx",
    "config",
    "docs",
    "scripts",
    "seed_data",
    "tests",
    "data/knowledge",
)

PROTECTED_FILES = (
    ".env",
    ".env.example",
    "requirements.txt",
    "package.json",
    "package-lock.json",
    "README.md",
)


@dataclass(frozen=True)
class CleanupResult:
    enabled: bool
    removed: list[str]
    recreated: list[str]
    skipped: list[str]
    reason: str = ""

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


def _truthy_env(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    value = raw.strip().lower()
    if value in TRUTHY:
        return True
    if value in FALSY:
        return False
    return default


def clean_on_start_enabled() -> bool:
    """Default is ON: every project launch starts from a clean lab workspace."""

    return _truthy_env("ALISX_CLEAN_ON_START", True)


def _split_env_list(raw: str | None) -> list[str]:
    if not raw:
        return []
    return [x.strip() for x in raw.replace(";", ",").split(",") if x.strip()]


def _resolve_under_root(root: Path, value: str | Path) -> Path | None:
    p = Path(value)
    if not p.is_absolute():
        p = root / p
    try:
        resolved = p.resolve()
        root_resolved = root.resolve()
        resolved.relative_to(root_resolved)
        return resolved
    except Exception:
        return None


def _is_protected(root: Path, path: Path) -> bool:
    try:
        rel = path.resolve().relative_to(root.resolve()).as_posix()
    except Exception:
        return True
    if rel in {"", "."}:
        return True
    for item in PROTECTED_FILES:
        if rel == item:
            return True
    for item in PROTECTED_DIRS:
        if rel == item or rel.startswith(item.rstrip("/") + "/"):
            return True
    return False


def _candidate_dirs(root: Path, extra_dirs: Iterable[str] = ()) -> list[Path]:
    items = list(DEFAULT_CLEAN_DIRS)
    items.extend(_split_env_list(os.getenv("ALISX_CLEAN_ON_START_DIRS")))
    items.extend(extra_dirs)
    # Also respect non-default runtime directories if the operator changed them.
    for env_name in ("ALISX_INPUT_DIR", "ALISX_REPORTS_DIR", "ALISX_EVIDENCE_DIR", "ALISX_PROOFS_DIR"):
        items.extend(_split_env_list(os.getenv(env_name)))
    out: list[Path] = []
    seen: set[str] = set()
    for item in items:
        resolved = _resolve_under_root(root, item)
        if not resolved:
            continue
        key = str(resolved)
        if key not in seen:
            out.append(resolved)
            seen.add(key)
    return out


def cleanup_runtime_artifacts(*, root: str | Path = ".", extra_dirs: Iterable[str] = (), recreate: bool = True) -> CleanupResult:
    root_path = Path(root).resolve()
    if not clean_on_start_enabled():
        return CleanupResult(enabled=False, removed=[], recreated=[], skipped=[], reason="ALISX_CLEAN_ON_START=false")

    removed: list[str] = []
    recreated: list[str] = []
    skipped: list[str] = []

    for path in _candidate_dirs(root_path, extra_dirs):
        rel = path.relative_to(root_path).as_posix()
        if _is_protected(root_path, path):
            skipped.append(rel)
            continue
        try:
            if path.exists():
                if path.is_dir():
                    shutil.rmtree(path)
                else:
                    path.unlink()
                removed.append(rel)
            if recreate and rel.startswith("data/"):
                path.mkdir(parents=True, exist_ok=True)
                recreated.append(rel)
        except Exception as exc:
            skipped.append(f"{rel}: {exc.__class__.__name__}: {exc}")

    return CleanupResult(enabled=True, removed=removed, recreated=recreated, skipped=skipped)


def write_cleanup_report(result: CleanupResult, *, reports_dir: str | Path = "data/reports") -> Path | None:
    try:
        rd = Path(reports_dir)
        rd.mkdir(parents=True, exist_ok=True)
        path = rd / "STARTUP_CLEANUP.json"
        import json

        path.write_text(json.dumps(result.to_dict(), indent=2, ensure_ascii=False), encoding="utf-8")
        return path
    except Exception:
        return None
