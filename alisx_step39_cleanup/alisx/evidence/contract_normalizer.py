from __future__ import annotations
from dataclasses import asdict, is_dataclass
from typing import Any

def _dict(obj: Any) -> dict[str, Any]:
    if obj is None: return {}
    if isinstance(obj, dict): return dict(obj)
    if is_dataclass(obj): return asdict(obj)
    return dict(getattr(obj, "__dict__", {}) or {})

NORMAL_SCHEMA = {"id", "kind", "executed", "status_code", "status", "reason", "role", "object_ids", "evidence_refs", "body_hash", "raw_request_ref"}

def normalize_contract(obj: Any, *, kind: str = "generic") -> dict[str, Any]:
    d = _dict(obj)
    result = {
        "id": str(d.get("id") or d.get("execution_id") or d.get("replay_id") or d.get("proof_id") or d.get("attempt_id") or ""),
        "kind": str(d.get("kind") or kind),
        "executed": bool(d.get("executed") if "executed" in d else d.get("executed_check", d.get("success", d.get("live_executed", False)))),
        "status_code": d.get("status_code") or d.get("code") or (d.get("response_metadata") or {}).get("status_code"),
        "status": str(d.get("status") or d.get("verdict") or "unknown"),
        "reason": str(d.get("reason") or d.get("decision_reason") or ""),
        "role": str(d.get("role") or d.get("actor_role") or "unknown"),
        "object_ids": list(d.get("object_ids") or ([] if not d.get("object_id") else [d.get("object_id")])),
        "evidence_refs": list(d.get("evidence_refs") or d.get("evidence") or []),
        "body_hash": str(d.get("body_hash") or d.get("response_hash") or ""),
        "raw_request_ref": str(d.get("raw_request_ref") or d.get("source_capture_id") or ""),
    }
    result["schema_mismatch"] = sorted(NORMAL_SCHEMA - set(result.keys()))
    return result

def normalize_many(items: list[Any], *, kind: str) -> dict[str, Any]:
    records = [normalize_contract(i, kind=kind) for i in items]
    executed_count = sum(1 for r in records if r["executed"])
    return {"records": records, "executed_count": executed_count, "schema_mismatch": sum(1 for r in records if r["schema_mismatch"])}
