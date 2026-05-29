from __future__ import annotations

"""Static guard against legacy proof/executor drift into canonical layers."""

from pathlib import Path
from typing import Iterable

CANONICAL_DIRS = ("alisx/pipeline", "alisx/decisions", "alisx/executor", "alisx/verification", "alisx/reporting")
FORBIDDEN_IMPORTS = ("from alisx.nexus", "import alisx.nexus")


def scan_legacy_imports(project_root: str | Path = ".", dirs: Iterable[str] = CANONICAL_DIRS) -> list[str]:
    root = Path(project_root)
    violations: list[str] = []
    for rel in dirs:
        base = root / rel
        if not base.exists():
            continue
        for path in base.rglob("*.py"):
            text = path.read_text(encoding="utf-8", errors="ignore")
            if any(token in text for token in FORBIDDEN_IMPORTS):
                violations.append(str(path.relative_to(root)))
    return sorted(set(violations))


def assert_no_legacy_imports(project_root: str | Path = ".") -> None:
    violations = scan_legacy_imports(project_root)
    if violations:
        raise AssertionError("Legacy nexus imports in canonical layer: " + ", ".join(violations))
