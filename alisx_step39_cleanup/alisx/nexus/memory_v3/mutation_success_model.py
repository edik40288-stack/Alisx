from __future__ import annotations

from collections import Counter, defaultdict
from typing import Any

from .target_memory import endpoint_key, stable_id


def _key_from_row(row: dict[str, Any]) -> str:
    key = str(row.get("endpoint_key") or "").strip()
    if key:
        return key
    method = str(row.get("method") or row.get("http_method") or "GET")
    endpoint = str(row.get("endpoint") or row.get("target_url") or row.get("url") or row.get("target") or "")
    return endpoint_key(method, endpoint)[0] if endpoint else ""


def build_mutation_success_model(
    working_mutations: list[dict[str, Any]],
    confirmed_findings: list[dict[str, Any]],
    replay_report: dict[str, Any] | None = None,
    executor_report: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Summarize mutation families that have historically produced useful evidence.

    This is not a second mutation planner. It emits compact feedback directives
    consumed by Memory V3's feedback loop, Mutation Engine and Prioritization.
    """
    family_by_key: dict[str, Counter[str]] = defaultdict(Counter)
    score_by_key: Counter[str] = Counter()
    evidence_by_key: dict[str, list[dict[str, Any]]] = defaultdict(list)

    for row in working_mutations or []:
        if not isinstance(row, dict):
            continue
        key = _key_from_row(row)
        if not key:
            continue
        family = str(row.get("family") or row.get("mutation_family") or row.get("operator") or "mutation")
        family_by_key[key][family] += 1
        score_by_key[key] += 2
        evidence_by_key[key].append({"source": "working_mutation", "family": family, "id": row.get("mutation_id") or row.get("id")})

    for row in confirmed_findings or []:
        if not isinstance(row, dict):
            continue
        key = _key_from_row(row)
        if not key:
            continue
        family = str(row.get("family") or row.get("mutation_family") or row.get("signal_type") or "confirmed")
        family_by_key[key][family] += 1
        score_by_key[key] += 5
        evidence_by_key[key].append({"source": "confirmed_finding", "family": family, "id": row.get("finding_id") or row.get("proof_id")})

    for row in ((replay_report or {}).get("cases") or (replay_report or {}).get("results") or []):
        if not isinstance(row, dict):
            continue
        status = str(row.get("status") or "").lower()
        if "stable" not in status and not row.get("stable"):
            continue
        key = _key_from_row(row)
        if not key:
            continue
        score_by_key[key] += 2
        evidence_by_key[key].append({"source": "stable_replay", "id": row.get("replay_id")})

    for row in ((executor_report or {}).get("results") or []):
        if not isinstance(row, dict):
            continue
        if str(row.get("status") or "").upper() not in {"DRY_RUN_APPROVED", "EXECUTED"}:
            continue
        key = _key_from_row(row)
        if not key:
            continue
        score_by_key[key] += 1
        evidence_by_key[key].append({"source": "guarded_executor", "id": row.get("execution_id"), "status": row.get("status")})

    out: list[dict[str, Any]] = []
    for key, score in score_by_key.items():
        top_families = [name for name, _ in family_by_key[key].most_common(5)]
        confidence = min(1.0, score / 10.0)
        out.append({
            "model_id": "mutation_success:" + stable_id(key, top_families, score),
            "endpoint_key": key,
            "score": int(score),
            "confidence": round(confidence, 3),
            "successful_families": top_families,
            "priority_delta": round(min(15.0, score * 1.5), 3),
            "mutation_budget_multiplier": round(1.0 + min(1.0, score / 10.0), 3),
            "recommended_action": "reuse_successful_mutation_family",
            "evidence": evidence_by_key[key][:12],
        })
    out.sort(key=lambda x: (-float(x.get("confidence", 0)), x.get("endpoint_key", "")))
    return out
