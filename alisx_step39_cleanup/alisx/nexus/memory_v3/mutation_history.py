from __future__ import annotations

from typing import Any

from .target_memory import TargetMemoryStore, endpoint_key


def ingest_mutation_history(store: TargetMemoryStore, report: dict[str, Any]) -> list[dict[str, Any]]:
    working: list[dict[str, Any]] = []
    for cand in report.get("candidates", []) or report.get("mutation_candidates", []) or []:
        if not isinstance(cand, dict):
            continue
        req = cand.get("mutated_request") or {}
        target = cand.get("target") or {}
        method = req.get("method") or target.get("method") or cand.get("method") or "GET"
        url = req.get("url") or target.get("endpoint") or cand.get("endpoint") or ""
        key, _, _, _ = endpoint_key(method, url)
        status = str(cand.get("status") or cand.get("verdict") or cand.get("mutation_reason") or "planned")
        payload = {
            "mutation_id": cand.get("mutation_id") or cand.get("id"),
            "operator": cand.get("operator") or cand.get("mutation_type"),
            "mutation_reason": cand.get("mutation_reason"),
            "confidence": cand.get("confidence"),
            "safety_profile": cand.get("safety_profile"),
        }
        store.add_history("mutation", key, status, "MUTATION_ENGINE.json", payload)
        if any(x in status.lower() for x in ("worked", "confirmed", "useful", "high", "test")) or payload.get("mutation_reason"):
            working.append({"endpoint_key": key, "status": status, **payload})
    return working
