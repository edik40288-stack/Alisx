from __future__ import annotations

from collections import Counter, defaultdict
from typing import Any

from .target_memory import endpoint_key, stable_id


def _key(row: dict[str, Any]) -> str:
    explicit = str(row.get("endpoint_key") or "").strip()
    if explicit:
        return explicit
    method = str(row.get("method") or "GET")
    endpoint = str(row.get("endpoint") or row.get("target_url") or row.get("url") or row.get("baseline_endpoint") or row.get("mutated_endpoint") or "")
    return endpoint_key(method, endpoint)[0] if endpoint else ""


def build_endpoint_noise_model(
    rejected_findings: list[dict[str, Any]],
    replay_report: dict[str, Any] | None = None,
    differential_report: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Detect endpoints that repeatedly create low-quality or unstable evidence."""
    score: Counter[str] = Counter()
    reasons: dict[str, list[str]] = defaultdict(list)
    evidence: dict[str, list[dict[str, Any]]] = defaultdict(list)

    for row in rejected_findings or []:
        if not isinstance(row, dict):
            continue
        key = _key(row)
        if not key:
            continue
        score[key] += 3
        reasons[key].append("rejected finding history")
        evidence[key].append({"source": "rejected_finding", "id": row.get("finding_id") or row.get("proof_id")})

    for row in ((replay_report or {}).get("results") or (replay_report or {}).get("cases") or []):
        if not isinstance(row, dict):
            continue
        status = str(row.get("status") or "").upper()
        if status in {"UNSTABLE", "PENDING_INCOMPLETE_CASE"} or row.get("stable") is False:
            key = _key(row)
            if key:
                score[key] += 2
                reasons[key].append("unstable replay")
                evidence[key].append({"source": "replay_harness", "status": row.get("status"), "id": row.get("replay_id")})

    for row in ((differential_report or {}).get("findings") or []):
        if not isinstance(row, dict):
            continue
        confidence = float(row.get("confidence") or 0.0)
        if confidence <= 0.25:
            key = _key(row)
            if key:
                score[key] += 1
                reasons[key].append("low-confidence differential")
                evidence[key].append({"source": "differential_engine", "signal": row.get("signal_type"), "confidence": confidence})

    out = []
    for key, value in score.items():
        confidence = min(1.0, value / 9.0)
        out.append({
            "model_id": "endpoint_noise:" + stable_id(key, value, reasons[key]),
            "endpoint_key": key,
            "score": int(value),
            "confidence": round(confidence, 3),
            "noise_score_delta": round(min(20.0, value * 2.0), 3),
            "mutation_budget_multiplier": round(max(0.25, 1.0 - min(0.75, value / 12.0)), 3),
            "replay_count_delta": 1 if value >= 5 else 0,
            "recommended_action": "suppress_noise_or_require_new_signal",
            "reasons": sorted(set(reasons[key])),
            "evidence": evidence[key][:12],
        })
    out.sort(key=lambda x: (-float(x.get("confidence", 0)), x.get("endpoint_key", "")))
    return out
