from __future__ import annotations

"""Canonical runtime evidence contract glue.

This is not a new verifier.  It is the shared receipt format that lets the
existing stages hand facts to each other without losing identity:

    candidate/mutation -> execution_id -> replay_id -> proof_id -> decision

All writers are idempotent.  The file is intentionally JSON and lives in
``data/reports/EVIDENCE_CONTRACTS.json`` so the final DecisionEngine can see the
same executed/replayed/proofed facts that the runtime stages already produced.
"""

import json
import time
from pathlib import Path
from typing import Any, Iterable

CONTRACT_FILE = "EVIDENCE_CONTRACTS.json"


def load_contracts(reports_dir: str | Path) -> dict[str, Any]:
    path = Path(reports_dir) / CONTRACT_FILE
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            data.setdefault("contracts", [])
            return data
    except Exception:
        pass
    return {
        "generated_at": time.time(),
        "purpose": "canonical glue: candidate_id -> execution_id -> replay_id -> proof_id -> decision_status",
        "contracts": [],
    }


def save_contracts(reports_dir: str | Path, payload: dict[str, Any]) -> None:
    path = Path(reports_dir)
    path.mkdir(parents=True, exist_ok=True)
    payload["generated_at"] = time.time()
    payload["contract_count"] = len(payload.get("contracts") or [])
    (path / CONTRACT_FILE).write_text(json.dumps(payload, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    (path / "EVIDENCE_CONTRACTS.md").write_text(_markdown(payload), encoding="utf-8")


CANONICAL_STATUS_FLOW = ("HYPOTHESIS", "EXECUTED", "REPLAY_STABLE", "PROOF_READY", "CONFIRMED")
CONFIRMED_STATUSES = {"CONFIRMED", "CONFIRMED_HIGH_CONFIDENCE", "CONFIRMED_IMPACT"}


def contract_unified_status(row: dict[str, Any]) -> str:
    """Return the one canonical progress label for a runtime evidence row.

    This is not a new layer.  It is the status vocabulary shared by existing
    executor/replay/proof/decision artifacts so reports cannot say
    decision=CONFIRMED while proof=false.
    """
    decision_status = str(row.get("decision_status") or row.get("status") or "").upper()
    proof = row.get("proof_contract") if isinstance(row.get("proof_contract"), dict) else {}
    proof_status = str(proof.get("verdict") or proof.get("status") or row.get("proof_status") or "").upper()
    proof_confirmed = bool(row.get("proof_confirmed")) or proof_status in CONFIRMED_STATUSES
    if decision_status in CONFIRMED_STATUSES and (proof_confirmed or row.get("ready_for_decision")):
        return "CONFIRMED"
    if proof_confirmed or row.get("proof_id") or proof:
        return "PROOF_READY"
    if row.get("replay_stable") or str((row.get("stage_status") or {}).get("replay") or "").upper() == "STABLE":
        return "REPLAY_STABLE"
    if row.get("executed_check") or row.get("execution_id") or any(isinstance(a, dict) and a.get("executed_check") for a in row.get("attempts", []) or []):
        return "EXECUTED"
    return "HYPOTHESIS"


def normalize_contract_status(row: dict[str, Any]) -> None:
    """Keep proof and decision status in one consistent lifecycle.

    A row may be CONFIRMED only when it has proof confirmation.  When the final
    DecisionEngine confirms a ready execution/replay/proof contract, this helper
    synchronizes proof_confirmed=true so downstream summaries stop contradicting
    FINAL_DECISIONS.
    """
    proof = row.get("proof_contract") if isinstance(row.get("proof_contract"), dict) else {}
    proof_status = str(proof.get("verdict") or proof.get("status") or row.get("proof_status") or "").upper()
    if proof_status in CONFIRMED_STATUSES:
        row["proof_confirmed"] = True
    decision_status = str(row.get("decision_status") or "").upper()
    if decision_status in CONFIRMED_STATUSES and row.get("ready_for_decision") and (row.get("proof_id") or proof or row.get("evidence_refs")):
        row["proof_confirmed"] = True
    if decision_status in CONFIRMED_STATUSES and not row.get("proof_confirmed"):
        # Keep the evidence row honest: confirmed impact without proof is proof-ready,
        # not final confirmed.  DecisionEngine can promote it later after proof sync.
        row["decision_status"] = "PROOF_READY"
    row["unified_status"] = contract_unified_status(row)
    row["verification_stage"] = row["unified_status"]


def upsert_contract(reports_dir: str | Path, key: str, updates: dict[str, Any]) -> dict[str, Any]:
    payload = load_contracts(reports_dir)
    contracts = payload.setdefault("contracts", [])
    contract = None
    for row in contracts:
        if isinstance(row, dict) and row.get("contract_key") == key:
            contract = row
            break
    if contract is None:
        contract = {
            "contract_key": key,
            "candidate_id": updates.get("candidate_id") or key,
            "mutation_id": updates.get("mutation_id") or "",
            "execution_id": updates.get("execution_id") or "",
            "replay_id": updates.get("replay_id") or "",
            "proof_id": updates.get("proof_id") or "",
            "evidence_refs": [],
            "attempts": [],
            "decision_status": "PENDING",
            "stage_status": {},
            "created_at": time.time(),
        }
        contracts.append(contract)
    _deep_merge(contract, updates)
    contract["updated_at"] = time.time()
    contract["evidence_refs"] = _unique_list(contract.get("evidence_refs") or [])
    contract["attempts"] = _dedupe_attempts(contract.get("attempts") or [])
    contract["ready_for_decision"] = is_ready_for_decision(contract)
    normalize_contract_status(contract)
    save_contracts(reports_dir, payload)
    return contract


def sync_execution_results(reports_dir: str | Path, rows: Iterable[dict[str, Any]]) -> None:
    for row in rows:
        if not isinstance(row, dict):
            continue
        execution_id = str(row.get("execution_id") or "")
        mutation_id = str(row.get("mutation_id") or "")
        if not execution_id and not mutation_id:
            continue
        key = mutation_id or execution_id
        status = str(row.get("status") or "").upper()
        executed = status in {"EXECUTED", "LIVE_EXECUTED"}
        ref = f"EXECUTION_RESULTS.json#execution_id={execution_id or mutation_id}"
        attempt = {
            "attempt_id": f"attempt_{execution_id or mutation_id}",
            "engine": "guarded_executor",
            "executed_check": executed,
            "status": status or "UNKNOWN",
            "reproducibility": "not_checked",
            "safety_classification": _safety(row),
            "evidence_refs": [ref],
            "details": {
                "execution_id": execution_id,
                "mutation_id": mutation_id,
                "target_url": row.get("target_url"),
                "method": row.get("method"),
                "response": row.get("response"),
                "request": row.get("request"),
                "expected_signal": row.get("expected_signal"),
                "required_actor": row.get("required_actor"),
                "proof_requirements": row.get("proof_requirements") or {},
                "execution_evidence": True,
            },
        }
        upsert_contract(reports_dir, key, {
            "candidate_id": str(row.get("candidate_id") or mutation_id or execution_id),
            "mutation_id": mutation_id,
            "execution_id": execution_id,
            "target_url": row.get("target_url"),
            "method": row.get("method"),
            "stage_status": {"execution": status or "UNKNOWN"},
            "executed_check": executed,
            "dry_run": bool(row.get("dry_run")),
            "execution_result": row,
            "attempts": [attempt],
            "evidence_refs": [ref],
            "decision_status": "EXECUTED" if executed else "BLOCKED_OR_NOT_EXECUTED",
        })


def sync_replay_results(reports_dir: str | Path, rows: Iterable[dict[str, Any]]) -> None:
    for row in rows:
        if not isinstance(row, dict):
            continue
        execution_id = str(row.get("execution_id") or "")
        mutation_id = str(row.get("mutation_id") or "")
        replay_id = str(row.get("replay_id") or "")
        key = mutation_id or execution_id or replay_id
        if not key:
            continue
        stable = bool(row.get("stable"))
        ref = f"REPLAY_HARNESS.json#replay_id={replay_id or key}"
        updates = {
            "candidate_id": mutation_id or execution_id or replay_id,
            "mutation_id": mutation_id,
            "execution_id": execution_id,
            "replay_id": replay_id,
            "stage_status": {"replay": "STABLE" if stable else str(row.get("status") or "UNSTABLE")},
            "replay_stable": stable,
            "replay_result": row,
            "evidence_refs": [ref],
        }
        if stable:
            updates["reproducibility"] = "replay_stable"
        upsert_contract(reports_dir, key, updates)


def sync_proof_contracts(reports_dir: str | Path, rows: Iterable[dict[str, Any]]) -> None:
    for row in rows:
        if not isinstance(row, dict):
            continue
        proof_id = str(row.get("contract_id") or row.get("proof_id") or "")
        mutation = row.get("mutation") if isinstance(row.get("mutation"), dict) else {}
        replay = row.get("replay_proof") if isinstance(row.get("replay_proof"), dict) else {}
        mutation_id = str(mutation.get("mutation_id") or row.get("mutation_id") or replay.get("mutation_id") or "")
        execution_id = str(replay.get("execution_id") or row.get("execution_id") or "")
        replay_id = str(replay.get("replay_id") or row.get("replay_id") or "")
        key = mutation_id or execution_id or proof_id
        if not key:
            continue
        ref = f"PROOF_CORE_V3.json#contract_id={proof_id or key}"
        evidence_refs = list(row.get("evidence_refs") or []) + [ref]
        proof_verdict = str(row.get("verdict") or row.get("status") or row.get("proof_stage") or "").upper()
        proof_confirmed = (
            proof_verdict in CONFIRMED_STATUSES
            or bool(proof_id and execution_id and replay_id and evidence_refs and (row.get("security_boundary_breach") or row.get("replay_proof") or row.get("live_replay_attacker_victim")))
        )
        upsert_contract(reports_dir, key, {
            "candidate_id": str(row.get("candidate_id") or mutation_id or execution_id or proof_id),
            "mutation_id": mutation_id,
            "execution_id": execution_id,
            "replay_id": replay_id,
            "proof_id": proof_id,
            "stage_status": {"proof": str(row.get("verdict") or row.get("proof_stage") or "REVIEW")},
            "proof_confirmed": proof_confirmed,
            "proof_status": "CONFIRMED" if proof_confirmed else str(row.get("verdict") or row.get("proof_stage") or "REVIEW"),
            "proof_contract": row,
            "impact": row.get("impact"),
            "safety_classification": row.get("safety_classification") or "authorized_lab_boundary",
            "evidence_refs": evidence_refs,
        })


def decision_attempts_from_contracts(reports_dir: str | Path) -> dict[str, list[dict[str, Any]]]:
    payload = load_contracts(reports_dir)
    out: dict[str, list[dict[str, Any]]] = {}
    for row in payload.get("contracts") or []:
        if not isinstance(row, dict):
            continue
        if not row.get("ready_for_decision"):
            continue
        candidate_id = str(row.get("candidate_id") or row.get("mutation_id") or row.get("execution_id") or row.get("contract_key"))
        out.setdefault(candidate_id, []).append(row)
    return out


def is_ready_for_decision(row: dict[str, Any]) -> bool:
    return bool(row.get("executed_check") and row.get("execution_id") and row.get("replay_id") and row.get("replay_stable") and (row.get("evidence_refs") or row.get("proof_id")))


def _safety(row: dict[str, Any]) -> str:
    return str(row.get("safety_classification") or (row.get("proof_requirements") or {}).get("safety_classification") or "authorized_lab_boundary")


def _deep_merge(dst: dict[str, Any], src: dict[str, Any]) -> None:
    for key, value in src.items():
        if isinstance(value, dict) and isinstance(dst.get(key), dict):
            _deep_merge(dst[key], value)
        elif isinstance(value, list) and isinstance(dst.get(key), list):
            dst[key].extend(value)
        elif value not in (None, "", [], {}):
            dst[key] = value


def _unique_list(values: list[Any]) -> list[Any]:
    out = []
    seen = set()
    for value in values:
        marker = json.dumps(value, sort_keys=True, default=str, ensure_ascii=False)
        if marker in seen:
            continue
        seen.add(marker)
        out.append(value)
    return out


def _dedupe_attempts(values: list[Any]) -> list[Any]:
    out = []
    seen = set()
    for item in values:
        if not isinstance(item, dict):
            continue
        key = str(item.get("attempt_id") or json.dumps(item, sort_keys=True, default=str))
        if key in seen:
            continue
        seen.add(key)
        out.append(item)
    return out


def _markdown(payload: dict[str, Any]) -> str:
    lines = ["# ALIS X — Evidence Contracts", "", "Canonical connection: candidate_id → execution_id → replay_id → proof_id → decision_status.", ""]
    rows = payload.get("contracts") or []
    lines.append(f"- contracts: **{len(rows)}**")
    ready = sum(1 for row in rows if isinstance(row, dict) and row.get("ready_for_decision"))
    lines.append(f"- ready_for_decision: **{ready}**")
    lines.append("")
    for row in rows[:80]:
        if not isinstance(row, dict):
            continue
        lines.append(f"- `{row.get('candidate_id') or row.get('contract_key')}` status={row.get('unified_status') or contract_unified_status(row)} exec={row.get('execution_id') or '-'} replay={row.get('replay_id') or '-'} proof={row.get('proof_id') or '-'} proof_confirmed={row.get('proof_confirmed')} ready={row.get('ready_for_decision')} stage={row.get('stage_status')}")
    return "\n".join(lines) + "\n"
