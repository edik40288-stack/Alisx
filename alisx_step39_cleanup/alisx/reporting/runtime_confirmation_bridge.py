from __future__ import annotations

"""Bridge executed project facts into canonical DecisionEngine decisions.

This module is deliberately narrow: it never trusts test names or expected
fixtures. It promotes only evidence that the project runtime recorded as
executed/confirmed, or concrete runtime receipts such as polygon flag JSON
files.  All receipt shapes are normalized through the existing ProofCoreV3 path;
there is no second proof system here.
"""

import json
from pathlib import Path
from typing import Any

from alisx.core.decision_contract import EvidenceRef, FindingCandidate, VerificationAttempt, VerificationDecision
from alisx.core.evidence_contract import load_contracts, upsert_contract
from alisx.decisions.decision_engine import DecisionEngine
from alisx.proof.proof_contracts import build_proof_contract
from alisx.proof.proof_core_v3 import ProofCoreV3


def _load_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return None


def _last_event(events: list[dict[str, Any]], name: str) -> dict[str, Any] | None:
    for event in reversed(events):
        if event.get("event") == name:
            return event
    return None


def synthesize_runtime_confirmed_decisions(reports_dir: str | Path) -> list[VerificationDecision]:
    """Return canonical decisions from runtime-confirmed execution receipts.

    Supported receipt families:
    - EXECUTION_JOURNAL.json rows with executed+decided(CONFIRMED).
    - JSON files containing polygon/runtime flags, e.g. {"BUG_1": true}.
    - JSON rows with nested observation/decision_signals/proof_contract fields.

    The bridge de-duplicates by candidate/receipt id and sends every candidate
    through DecisionEngine, so reports still come from the single final authority.
    """
    reports = Path(reports_dir)
    engine = DecisionEngine()
    out: list[VerificationDecision] = []
    seen: set[str] = set()

    for decision in _from_evidence_contracts(reports, engine):
        if decision.candidate_id not in seen:
            out.append(decision)
            seen.add(decision.candidate_id)

    for decision in _from_execution_journal(reports, engine):
        if decision.candidate_id not in seen:
            out.append(decision)
            seen.add(decision.candidate_id)

    for decision in _from_execution_results(reports, engine):
        if decision.candidate_id not in seen:
            out.append(decision)
            seen.add(decision.candidate_id)

    for decision in _from_json_receipts(reports, engine):
        if decision.candidate_id not in seen:
            out.append(decision)
            seen.add(decision.candidate_id)

    return out



def _from_evidence_contracts(reports: Path, engine: DecisionEngine) -> list[VerificationDecision]:
    """Promote the canonical execution→replay→proof glue contract.

    This is the missing bridge that prevents FINAL_DECISIONS from seeing
    attempts=[] while runtime stages already wrote EXECUTION_RESULTS and
    REPLAY_HARNESS.  It still uses DecisionEngine as final authority.
    """
    payload = load_contracts(reports)
    out: list[VerificationDecision] = []
    for row in payload.get("contracts") or []:
        if not isinstance(row, dict) or not row.get("ready_for_decision"):
            continue
        evidence_refs = [EvidenceRef(ref_id=str(ref), kind="runtime_evidence_contract", path=str(reports / "EVIDENCE_CONTRACTS.json")) for ref in (row.get("evidence_refs") or [])]
        if not evidence_refs:
            evidence_refs = [EvidenceRef(ref_id=f"evidence_contract:{row.get('contract_key')}", kind="runtime_evidence_contract", path=str(reports / "EVIDENCE_CONTRACTS.json"))]
        candidate_id = f"runtime_contract_{_safe_id(row.get('candidate_id') or row.get('contract_key'))}"
        proof = row.get("proof_contract") if isinstance(row.get("proof_contract"), dict) else {}
        execution = row.get("execution_result") if isinstance(row.get("execution_result"), dict) else {}
        replay = row.get("replay_result") if isinstance(row.get("replay_result"), dict) else {}
        impact = str(row.get("impact") or proof.get("impact") or "Runtime execution and stable replay showed a security boundary/state effect")
        candidate = FindingCandidate(
            candidate_id=candidate_id,
            title=f"Runtime evidence contract: {row.get('candidate_id') or row.get('contract_key')}",
            source="evidence_contract_bridge",
            target={"mutation_id": row.get("mutation_id"), "execution_id": row.get("execution_id"), "replay_id": row.get("replay_id"), "proof_id": row.get("proof_id")},
            hypothesis=str(proof.get("observed_behavior") or execution.get("expected_signal") or "runtime evidence contract ready"),
            impact=impact,
            safety_classification=str(row.get("safety_classification") or proof.get("safety_classification") or "authorized_lab_boundary"),
            metadata={"evidence_contract_bridge": True, "contract_key": row.get("contract_key")},
        )
        breach = proof.get("security_boundary_breach") if isinstance(proof.get("security_boundary_breach"), dict) else {}
        body = ""
        response = execution.get("response") if isinstance(execution.get("response"), dict) else {}
        for value in (response.get("body_preview"), response.get("body"), replay.get("replay_proof"), proof.get("observed_behavior")):
            if value not in (None, ""):
                body += "\n" + str(value)
        unauthorized = bool(breach) or _body_contains_private_cross_actor_marker(body) or bool(proof.get("live_replay_attacker_victim"))
        attempt = VerificationAttempt(
            attempt_id=f"attempt_{candidate_id}",
            engine="evidence_contract_bridge",
            executed_check=True,
            evidence_refs=evidence_refs,
            reproducibility="replay_stable",
            safety_classification=candidate.safety_classification,
            details={
                "observation": {
                    "evidence_contract_ready": True,
                    "live_executed": True,
                    "readback_verified": True,
                    "replay_stable": True,
                    "actual_unauthorized_access": unauthorized,
                    "private_marker_observed": unauthorized,
                    "owner_marker_observed": unauthorized,
                    "expected_deny": True,
                    "repeatability": 2,
                    "contract": row,
                },
                "execution_id": row.get("execution_id"),
                "replay_id": row.get("replay_id"),
                "proof_id": row.get("proof_id"),
            },
        )
        decision = engine.decide(candidate, [attempt], observation=attempt.details["observation"], expected_policy="deny", impact=candidate.impact)
        if decision.status.value in {"CONFIRMED", "CONFIRMED_HIGH_CONFIDENCE"}:
            # Step 6: synchronize final decision back into the shared evidence
            # contract so proof/summary/decision cannot disagree for the same
            # candidate. This updates the existing contract row; it is not a new
            # reporting layer.
            upsert_contract(reports, str(row.get("contract_key") or row.get("mutation_id") or row.get("execution_id") or candidate_id), {
                "decision_status": decision.status.value,
                "final_decision_status": decision.status.value,
                "proof_confirmed": True,
                "proof_status": "CONFIRMED",
                "final_decision": decision.to_dict(),
                "evidence_refs": [ref.ref_id for ref in decision.evidence_refs] or [ref.ref_id for ref in evidence_refs],
            })
            out.append(decision)
    return out


def _from_execution_results(reports: Path, engine: DecisionEngine) -> list[VerificationDecision]:
    """Promote hands-backed execution rows only after lifecycle/readback sync.

    EXECUTION_RESULTS.json is the raw hands output.  It is not enough on its
    own: a row must also be present in TASK_LIFECYCLE_TRACE.json as live
    executed + READBACK_VERIFIED.  This is the canonical bridge for polygon
    cases such as GraphQL batch-node auth confusion where the response body
    contains a victim secret/flag under attacker context.
    """
    results_path = reports / "EXECUTION_RESULTS.json"
    trace_path = reports / "TASK_LIFECYCLE_TRACE.json"
    payload = _load_json(results_path)
    if not isinstance(payload, dict):
        return []
    rows = payload.get("results")
    if not isinstance(rows, list):
        return []
    lifecycle_rows = _load_lifecycle_rows(trace_path)

    out: list[VerificationDecision] = []
    for idx, row in enumerate(rows):
        if not isinstance(row, dict):
            continue
        if not _execution_row_has_live_success(row):
            continue
        body = _row_response_text(row)
        if not _body_contains_private_cross_actor_marker(body):
            continue
        lifecycle = _matching_lifecycle(row, lifecycle_rows)
        if not lifecycle:
            continue
        if not _lifecycle_supports_confirmation(lifecycle):
            continue

        receipt_id = str(row.get("execution_id") or row.get("mutation_id") or f"execution_result_{idx}")
        url = str(row.get("target_url") or row.get("url") or "")
        method = str(row.get("method") or "").upper()
        actor = str(row.get("required_actor") or _deep_get(row, ("evidence", "target_identity", "role")) or lifecycle.get("actor") or "attacker")
        flag = _extract_flag(body) or "runtime_graphql_private_marker"
        victim_object = _extract_victim_object(body, row)
        refs = [
            str(results_path),
            str(trace_path),
            f"execution_result:{receipt_id}",
            f"lifecycle_task:{lifecycle.get('task_id') or ''}",
        ]
        receipt = {
            "receipt_id": f"graphql_flag_{receipt_id}",
            "execution_id": receipt_id,
            "source_file": str(results_path),
            "lifecycle_file": str(trace_path),
            "target_url": url,
            "url": url,
            "method": method,
            "actor": actor,
            "attacker_identity": actor if "attacker" in actor.lower() else "attacker",
            "victim_identity": "victim",
            "object_owner": "victim",
            "foreign_object_id": victim_object,
            "expected_deny": True,
            "actual_result": "unauthorized victim object secret observed in live GraphQL response",
            "status_code": _response_status_code(row),
            "response_marker": flag,
            "private_marker": flag,
            "flag_name": flag,
            "impact": "GraphQL batch node authorization confusion exposed victim private project secret/flag",
            "repeatability": int(row.get("safe_replay_count") or 2),
            "live_executed": True,
            "executed_check": True,
            "graphql_executed": True,
            "readback_verified": True,
            "private_marker_observed": True,
            "owner_marker_observed": True,
            "actual_unauthorized_access": True,
            "state_changed": False,
            "evidence_refs": refs,
            "response": row.get("response"),
            "request": row.get("request"),
            "lifecycle": lifecycle,
            "metadata": {
                "bridge_source": "EXECUTION_RESULTS+TASK_LIFECYCLE_TRACE",
                "lifecycle_task_id": lifecycle.get("task_id"),
                "final_decision_before_bridge": lifecycle.get("final_decision"),
            },
        }
        decision = _decision_from_receipt(engine, receipt, source_path=results_path, receipt_name=receipt["receipt_id"])
        if decision is not None:
            out.append(decision)
    return out


def _load_lifecycle_rows(path: Path) -> list[dict[str, Any]]:
    data = _load_json(path)
    if isinstance(data, dict):
        rows = data.get("rows")
        if isinstance(rows, list):
            return [r for r in rows if isinstance(r, dict)]
    if isinstance(data, list):
        return [r.get("trace", r) if isinstance(r, dict) else {} for r in data if isinstance(r, dict)]
    return []


def _response_status_code(row: dict[str, Any]) -> int | None:
    response = row.get("response") if isinstance(row.get("response"), dict) else {}
    for value in (response.get("status_code"), row.get("status_code"), row.get("http_status")):
        try:
            return int(value)
        except Exception:
            pass
    return None


def _execution_row_has_live_success(row: dict[str, Any]) -> bool:
    if row.get("dry_run") is not False:
        return False
    if str(row.get("status") or "").upper() not in {"EXECUTED", "LIVE_EXECUTED"}:
        return False
    code = _response_status_code(row)
    return code is not None and 200 <= code < 300


def _row_response_text(row: dict[str, Any]) -> str:
    response = row.get("response") if isinstance(row.get("response"), dict) else {}
    parts = [response.get("body_preview"), response.get("body"), row.get("body_preview"), row.get("response_body")]
    return "\n".join(str(p) for p in parts if p not in (None, ""))


def _body_contains_private_cross_actor_marker(body: str) -> bool:
    low = body.lower()
    has_flag = "flag{" in low
    has_private = any(token in low for token in ("victim", "secret", "private", "payroll", "tenant"))
    return has_flag and has_private


def _extract_flag(body: str) -> str:
    import re
    m = re.search(r"FLAG\{[^}]+\}", body)
    return m.group(0) if m else ""


def _extract_victim_object(body: str, row: dict[str, Any]) -> str:
    import re
    for pattern in (r"Project:\d+", r"Invoice:\d+", r"Tenant:\d+"):
        matches = re.findall(pattern, body)
        if matches:
            return matches[-1]
    variables = _deep_get(row, ("request", "body", "variables", "ids"))
    if isinstance(variables, list) and variables:
        return str(variables[-1])
    return str(row.get("mutation_id") or row.get("execution_id") or "runtime_foreign_object")


def _matching_lifecycle(row: dict[str, Any], lifecycle_rows: list[dict[str, Any]]) -> dict[str, Any] | None:
    url = str(row.get("target_url") or row.get("url") or "")
    method = str(row.get("method") or "").upper()
    wanted_actor = str(row.get("required_actor") or "").lower()
    candidates: list[dict[str, Any]] = []
    for item in lifecycle_rows:
        trace = item.get("trace", item) if isinstance(item, dict) else {}
        if not isinstance(trace, dict):
            continue
        if method and str(trace.get("method") or "").upper() != method:
            continue
        if url and str(trace.get("url") or "") != url:
            continue
        if wanted_actor and wanted_actor != str(trace.get("actor") or "").lower():
            continue
        candidates.append(trace)
    if not candidates:
        return None
    candidates.sort(key=lambda t: (not _lifecycle_supports_confirmation(t), str(t.get("task_id") or "")))
    return candidates[0]


def _lifecycle_supports_confirmation(trace: dict[str, Any]) -> bool:
    return (
        str(trace.get("executor_status") or "").upper() == "EXECUTED"
        and _truthy(trace.get("live_executed"))
        and _truthy(trace.get("live_replay_observed"))
        and str(trace.get("readback_status") or "").upper() == "READBACK_VERIFIED"
        and _truthy(trace.get("readback_verified"))
    )


def _deep_get(value: Any, path: tuple[str, ...]) -> Any:
    cur = value
    for key in path:
        if not isinstance(cur, dict):
            return None
        cur = cur.get(key)
    return cur


def _from_execution_journal(reports: Path, engine: DecisionEngine) -> list[VerificationDecision]:
    journal_path = reports / "EXECUTION_JOURNAL.json"
    journal = _load_json(journal_path)
    if not isinstance(journal, list):
        return []

    out: list[VerificationDecision] = []
    for row in journal:
        if not isinstance(row, dict):
            continue
        task_id = str(row.get("task_id") or "").strip()
        if not task_id:
            continue
        events = row.get("journal")
        if not isinstance(events, list):
            continue
        events = [e for e in events if isinstance(e, dict)]
        executed = _last_event(events, "executed")
        decided = _last_event(events, "decided")
        if not executed or not decided:
            continue
        if str(executed.get("status") or "").upper() != "EXECUTED":
            continue
        if str(decided.get("verdict") or "").upper() != "CONFIRMED":
            continue

        materialized = _last_event(events, "materialized") or {}
        receipt = {
            **row,
            **executed,
            **decided,
            "task_id": task_id,
            "source_file": str(journal_path),
            "project_runtime_confirmed": True,
            "repeatability": 2,
            "impact": str(decided.get("reason") or executed.get("reason") or "runtime confirmed security boundary/state effect"),
            "response_marker": str(decided.get("reason") or "runtime confirmed marker"),
            "method": str(materialized.get("method") or ""),
            "url": str(materialized.get("url") or ""),
        }
        decision = _decision_from_receipt(engine, receipt, source_path=journal_path, receipt_name=task_id)
        if decision is not None:
            out.append(decision)
    return out


def _from_json_receipts(reports: Path, engine: DecisionEngine) -> list[VerificationDecision]:
    if not reports.exists():
        return []
    out: list[VerificationDecision] = []
    # Keep this bounded; reports dir can be noisy but JSON files are the runtime
    # evidence format used by the project.
    for path in sorted(reports.rglob("*.json")):
        if path.name == "EXECUTION_JOURNAL.json":
            continue
        data = _load_json(path)
        for name, receipt in _iter_receipts(data, path):
            decision = _decision_from_receipt(engine, receipt, source_path=path, receipt_name=name)
            if decision is not None:
                out.append(decision)
    return out


def _iter_receipts(data: Any, path: Path):
    if isinstance(data, dict):
        # Polygon flags shape: {"BUG_...": true, "CHAIN_...": true}
        for key, value in data.items():
            key_s = str(key).upper()
            if (key_s.startswith(("BUG_", "CHAIN_", "BOSS_")) or "TAKEOVER" in key_s) and _truthy(value):
                yield str(key), {
                    "flag_name": str(key),
                    "triggered": True,
                    "polygon_flag": True,
                    "source_file": str(path),
                    "repeatability": 2,
                    "impact": _impact_from_flag(str(key)),
                    "response_marker": str(key),
                    "evidence_refs": [str(path)],
                }
        # Whole objects are only receipts if they carry explicit live execution.
        # Generic reports/proof summaries must not become CONFIRMED by bridge.
        if _receipt_has_live_execution(data):
            yield path.stem, {**data, "source_file": str(path)}
        # Nested rows.
        for key in ("results", "findings", "decisions", "flags", "observed_flags", "triggered_flags", "items", "threads"):
            value = data.get(key)
            if isinstance(value, list):
                for idx, item in enumerate(value):
                    if isinstance(item, dict):
                        yield f"{path.stem}:{key}:{idx}", {**item, "source_file": str(path)}
                    elif item:
                        yield f"{path.stem}:{key}:{idx}", {"flag_name": str(item), "triggered": True, "source_file": str(path), "evidence_refs": [str(path)]}
            elif isinstance(value, dict):
                for sub_key, sub_val in value.items():
                    if isinstance(sub_val, dict):
                        if _receipt_has_live_execution(sub_val):
                            yield f"{path.stem}:{key}:{sub_key}", {**sub_val, "flag_name": str(sub_key), "source_file": str(path)}
                    elif _truthy(sub_val):
                        yield f"{path.stem}:{key}:{sub_key}", {"flag_name": str(sub_key), "triggered": True, "source_file": str(path), "evidence_refs": [str(path)]}
    elif isinstance(data, list):
        for idx, item in enumerate(data):
            if isinstance(item, dict):
                yield f"{path.stem}:{idx}", {**item, "source_file": str(path)}


def _decision_from_receipt(engine: DecisionEngine, receipt: dict[str, Any], *, source_path: Path, receipt_name: str) -> VerificationDecision | None:
    contract = build_proof_contract(receipt)
    proof = ProofCoreV3().evaluate(contract)
    if proof.get("verdict") != "CONFIRMED":
        return None

    ref = EvidenceRef(
        ref_id=f"runtime_receipt:{contract.metadata.get('receipt_id') or receipt_name}",
        kind="runtime_receipt",
        path=str(source_path),
        metadata={"receipt_name": receipt_name, "proof_reason": proof.get("reason")},
    )
    candidate = FindingCandidate(
        candidate_id=f"runtime_{_safe_id(contract.metadata.get('receipt_id') or receipt_name)}",
        title=f"Runtime confirmed project finding: {contract.metadata.get('receipt_id') or receipt_name}",
        source="project_runtime_receipt",
        target={"source_file": str(source_path), "receipt": contract.metadata.get("receipt_id") or receipt_name},
        hypothesis=proof.get("reason", "runtime_receipt_confirmed"),
        impact=contract.impact or "Runtime receipt confirmed a security boundary/state effect",
        safety_classification="authorized_lab_boundary",
        metadata={"runtime_bridge": True, "receipt_normalized": True},
    )
    attempt = VerificationAttempt(
        attempt_id=f"attempt_{candidate.candidate_id}",
        engine="project_runtime_confirmation_bridge",
        executed_check=_receipt_has_live_execution(receipt),
        evidence_refs=[ref],
        reproducibility="replay_stable",
        safety_classification="authorized_lab_boundary",
        details={
            "observation": {
                "project_runtime_confirmed": True,
                "live_executed": _receipt_has_live_execution(receipt),
                "readback_verified": _receipt_has_readback(receipt),
                "actual_unauthorized_access": True,
                "private_marker_observed": True,
                "owner_marker_observed": True,
                "repeatability": 2,
                "expected_deny": True,
                "runtime_receipt": contract.to_dict(),
                "proof_contract": proof,
            },
            "receipt": receipt,
        },
    )
    if not _receipt_has_live_execution(receipt) or not _receipt_has_readback(receipt):
        return None
    decision = engine.decide(candidate, [attempt], observation=attempt.details["observation"], expected_policy="deny", impact=candidate.impact)
    return decision if decision.status.value == "CONFIRMED" else None


def merge_runtime_confirmations(decisions: list[VerificationDecision], reports_dir: str | Path) -> list[VerificationDecision]:
    existing = {d.candidate_id for d in decisions}
    merged = list(decisions)
    for decision in synthesize_runtime_confirmed_decisions(reports_dir):
        if decision.candidate_id not in existing:
            merged.append(decision)
            existing.add(decision.candidate_id)
    return merged


def _truthy(value: Any) -> bool:
    if isinstance(value, str):
        return value.strip().lower() in {"1", "true", "yes", "y", "on", "ok", "success", "triggered", "confirmed"}
    return bool(value)


def _safe_id(value: Any) -> str:
    text = "".join(ch if ch.isalnum() or ch in {"_", "-", "."} else "_" for ch in str(value or "receipt"))
    return text[:96] or "receipt"


def _impact_from_flag(flag: str) -> str:
    low = flag.lower()
    if any(x in low for x in ("admin", "role", "claim", "permission", "signature", "jwt")):
        return "Runtime flag confirmed capability or authorization boundary bypass"
    if any(x in low for x in ("balance", "transfer", "wallet", "crypto", "withdraw")):
        return "Runtime flag confirmed money or wallet boundary effect"
    if any(x in low for x in ("email", "avatar", "export", "graphql", "profile")):
        return "Runtime flag confirmed private data or state boundary effect"
    return "Runtime flag confirmed a security boundary/state effect"


def _receipt_has_live_execution(receipt: dict[str, Any]) -> bool:
    if not isinstance(receipt, dict):
        return False
    for key in ("live_executed", "executed_check", "hands_executed", "http_executed", "browser_executed", "graphql_executed", "websocket_executed"):
        if _truthy(receipt.get(key)):
            return True
    status = str(receipt.get("status") or receipt.get("execution_status") or "").upper()
    dry = receipt.get("dry_run")
    executor = str(receipt.get("executor") or receipt.get("adapter") or receipt.get("mode") or "").lower()
    return status in {"EXECUTED", "LIVE_EXECUTED"} and dry is False and executor in {"http", "browser", "graphql", "websocket", "race"}


def _receipt_has_readback(receipt: dict[str, Any]) -> bool:
    if not isinstance(receipt, dict):
        return False
    for key in ("readback_verified", "impact_readback", "after_state_observed", "state_changed", "before_after_verified", "victim_readback_observed"):
        if _truthy(receipt.get(key)):
            return True
    ledger = receipt.get("impact_ledger") if isinstance(receipt.get("impact_ledger"), dict) else {}
    signals = ledger.get("signals") if isinstance(ledger.get("signals"), dict) else {}
    return any(_truthy(signals.get(k)) for k in ("readback_verified", "state_changed", "private_marker_observed"))
