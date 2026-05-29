from __future__ import annotations

"""Local KEV/CVE cache loader for ALISX.

This loader is intentionally offline-first.  Engines may consume the cached
knowledge base, but a version-only match is never sufficient for CONFIRMED.
"""

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable


DEFAULT_KEV_CACHE = Path(__file__).resolve().parents[2] / "data" / "knowledge" / "kev_cache.json"


@dataclass(frozen=True)
class KEVRecord:
    cve_id: str
    component: str
    affected_versions: list[str] = field(default_factory=list)
    vendor_project: str = ""
    vulnerability_name: str = ""
    required_behavior: list[str] = field(default_factory=list)
    safe_verification: list[str] = field(default_factory=list)
    source: str = "local_cache"
    metadata: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "KEVRecord":
        return cls(
            cve_id=str(data.get("cve_id") or data.get("cveID") or data.get("id") or "").upper(),
            component=str(data.get("component") or data.get("product") or data.get("package") or "").lower(),
            affected_versions=[str(v) for v in data.get("affected_versions") or data.get("versions") or []],
            vendor_project=str(data.get("vendor_project") or data.get("vendorProject") or ""),
            vulnerability_name=str(data.get("vulnerability_name") or data.get("vulnerabilityName") or ""),
            required_behavior=[str(v) for v in data.get("required_behavior") or []],
            safe_verification=[str(v) for v in data.get("safe_verification") or []],
            source=str(data.get("source") or "local_cache"),
            metadata={k: v for k, v in data.items() if k not in {"cve_id", "cveID", "id", "component", "product", "package", "affected_versions", "versions"}},
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "cve_id": self.cve_id,
            "component": self.component,
            "affected_versions": list(self.affected_versions),
            "vendor_project": self.vendor_project,
            "vulnerability_name": self.vulnerability_name,
            "required_behavior": list(self.required_behavior),
            "safe_verification": list(self.safe_verification),
            "source": self.source,
            "metadata": dict(self.metadata),
        }


def load_kev_cache(path: str | Path | None = None) -> list[KEVRecord]:
    cache_path = Path(path) if path else DEFAULT_KEV_CACHE
    if not cache_path.exists():
        return []
    try:
        payload = json.loads(cache_path.read_text(encoding="utf-8"))
    except Exception:
        return []
    if isinstance(payload, dict):
        records = payload.get("vulnerabilities") or payload.get("records") or []
    elif isinstance(payload, list):
        records = payload
    else:
        records = []
    return [KEVRecord.from_dict(item) for item in records if isinstance(item, dict) and (item.get("cve_id") or item.get("cveID") or item.get("id"))]


def match_component(component: str, version: str, records: Iterable[KEVRecord]) -> list[KEVRecord]:
    comp = str(component or "").lower().strip()
    ver = str(version or "").strip()
    matches: list[KEVRecord] = []
    for record in records:
        if record.component and record.component not in comp and comp not in record.component:
            continue
        if not record.affected_versions or ver in record.affected_versions or "*" in record.affected_versions:
            matches.append(record)
    return matches
