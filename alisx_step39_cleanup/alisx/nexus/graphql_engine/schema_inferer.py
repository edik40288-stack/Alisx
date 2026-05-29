from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

from .operation_catalog import GraphQLOperationRecord

SENSITIVE_FIELD_HINTS = {"email", "token", "secret", "key", "apiKey", "password", "role", "permission", "admin", "billing", "invoice", "balance", "owner", "tenant", "workspace"}


@dataclass(slots=True)
class GraphQLSchemaInference:
    type_name: str
    fields: list[str] = field(default_factory=list)
    sensitive_fields: list[str] = field(default_factory=list)
    operations: list[str] = field(default_factory=list)
    confidence: float = 0.65

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def infer_schema(records: list[GraphQLOperationRecord]) -> list[GraphQLSchemaInference]:
    by_type: dict[str, dict[str, Any]] = {}
    for rec in records:
        typename = _infer_type(rec)
        slot = by_type.setdefault(typename, {"fields": set(), "sensitive": set(), "ops": set(), "confidence": 0.55})
        slot["fields"].update(rec.fields)
        slot["ops"].add(rec.operation_id)
        for f in rec.fields:
            if _sensitive(f):
                slot["sensitive"].add(f)
        if rec.object_refs:
            slot["confidence"] = max(slot["confidence"], 0.74)
        if any(f in rec.fields for f in ("id", "owner", "role", "tenant", "workspace")):
            slot["confidence"] = max(slot["confidence"], 0.82)
    return [GraphQLSchemaInference(k, sorted(v["fields"])[:160], sorted(v["sensitive"])[:80], sorted(v["ops"])[:80], float(v["confidence"])) for k, v in sorted(by_type.items())]


def _infer_type(rec: GraphQLOperationRecord) -> str:
    name = (rec.name or "").strip()
    if name and name != "anonymous":
        for prefix in ("Get", "List", "Create", "Update", "Delete", "Fetch", "Load"):
            if name.startswith(prefix) and len(name) > len(prefix):
                return name[len(prefix):]
        return name
    for f in rec.fields:
        if f and f[0].isupper():
            return f
    return "UnknownGraphQLType"


def _sensitive(field: str) -> bool:
    low = str(field).lower()
    return any(h.lower() in low for h in SENSITIVE_FIELD_HINTS)
