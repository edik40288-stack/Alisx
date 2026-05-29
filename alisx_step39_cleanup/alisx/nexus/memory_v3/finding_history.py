from __future__ import annotations

from typing import Any

from .target_memory import TargetMemoryStore, endpoint_key


def ingest_finding_history(store: TargetMemoryStore, reports: dict[str, Any]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    rejected: list[dict[str, Any]] = []
    confirmed: list[dict[str, Any]] = []

    def add(kind: str, item: dict[str, Any], source: str) -> None:
        method = item.get("method") or "GET"
        raw = item.get("endpoint") or item.get("target") or item.get("baseline_endpoint") or item.get("mutated_endpoint") or item.get("vulnerable_object") or ""
        key, _, _, _ = endpoint_key(method, str(raw))
        verdict = str(item.get("verdict") or item.get("status") or item.get("confidence") or kind)
        payload = {"source": source, "signal_type": item.get("signal_type") or item.get("type"), "impact": item.get("impact"), "reason": item.get("reason") or item.get("rejection_reason"), "raw_id": item.get("finding_id") or item.get("contract_id") or item.get("id")}
        store.add_history("finding", key, verdict, source, payload)
        row = {"endpoint_key": key, "verdict": verdict, **payload}
        if kind == "confirmed":
            confirmed.append(row)
        else:
            rejected.append(row)

    proof = reports.get("proof") or {}
    for item in proof.get("confirmed_contracts", []) or proof.get("confirmed", []) or []:
        if isinstance(item, dict):
            add("confirmed", item, "PROOF_CORE_V3.json")
    for item in proof.get("rejected_incomplete_contracts", []) or proof.get("rejected", []) or []:
        if isinstance(item, dict):
            add("rejected", item, "PROOF_CORE_V3.json")

    diff = reports.get("differential") or {}
    for item in diff.get("findings", []) or []:
        if isinstance(item, dict):
            status = str(item.get("severity_hint") or item.get("confidence") or "observed")
            add("confirmed" if "confirmed" in status.lower() else "rejected", item, "DIFFERENTIAL_ENGINE.json")

    return rejected, confirmed
