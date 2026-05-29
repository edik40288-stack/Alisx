from __future__ import annotations
"""Final aggregation: single run truth table.

Merges execution/replay/proof/decision records without inventing verdicts.  The
output is intentionally boring: one row per candidate, with explicit refs and
status counters so later stages cannot silently lose evidence.
"""
import json, time
from pathlib import Path
from typing import Any

FINAL_TRUTH_TABLE_NAME = "FINAL_TRUTH_TABLE.json"

def _rows(data: Any, *keys: str) -> list[dict[str, Any]]:
    if data is None: return []
    if isinstance(data, list): return [x for x in data if isinstance(x, dict)]
    if isinstance(data, dict):
        for k in keys + ("rows","results","items","executions","execution_results","replay_results","proofs","decisions","candidates"):
            if isinstance(data.get(k), list): return [x for x in data[k] if isinstance(x, dict)]
        return [data]
    return []

def _cid(row: dict[str, Any]) -> str:
    for k in ("candidate_id","id","proof_id","contract_id","execution_id","replay_id","source_capture_id"):
        if row.get(k): return str(row[k])
    return str(row.get("endpoint") or row.get("url") or row.get("route") or "unknown")

def _map(rows: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    out={}
    for r in rows:
        out.setdefault(_cid(r), r)
    return out

def _status(row: dict[str, Any] | None) -> str:
    if not row: return "missing"
    return str(row.get("status") or row.get("verdict") or row.get("result") or ("executed" if row.get("status_code") else "present")).lower()


def _upper(row: dict[str, Any] | None, *keys: str) -> str:
    if not row:
        return ""
    for key in keys:
        value = row.get(key)
        if value:
            return str(value).upper()
    return ""


def _confirmed_impact_status(row: dict[str, Any]) -> bool:
    return row.get("offensive_verdict") == "CONFIRMED" or row.get("final_verdict") in {"CONFIRMED", "CONFIRMED_HIGH_CONFIDENCE"}


def _confirmed_proof_status(row: dict[str, Any]) -> bool:
    return row.get("reporting_verdict") == "REPORT_READY" or row.get("final_verdict") == "CONFIRMED" or row.get("proof_status") == "confirmed"

def aggregate_final_truth(execution_results: Any=None, replay_results: Any=None, proof_results: Any=None, decision_results: Any=None, *, reports_dir: str|Path|None=None) -> dict[str, Any]:
    exec_rows=_rows(execution_results,"execution_results")
    replay_rows=_rows(replay_results,"replay_results")
    proof_rows=_rows(proof_results,"proofs","proof_contracts")
    decision_rows=_rows(decision_results,"decisions")
    maps={"execution":_map(exec_rows),"replay":_map(replay_rows),"proof":_map(proof_rows),"decision":_map(decision_rows)}
    all_ids=sorted(set().union(*(set(m) for m in maps.values())))
    table=[]
    lost=[]
    for cid in all_ids:
        ex=maps["execution"].get(cid); rp=maps["replay"].get(cid); pr=maps["proof"].get(cid); dc=maps["decision"].get(cid)
        refs=[]
        for row in (ex,rp,pr,dc):
            if isinstance(row,dict):
                refs += [str(x) for x in (row.get("evidence_refs") or row.get("refs") or [])]
                for k in ("execution_id","replay_id","proof_id","contract_id","decision_id","raw_ref"):
                    if row.get(k): refs.append(str(row[k]))
        final_verdict = str((dc or pr or {}).get("verdict") or (dc or pr or {}).get("status") or "INCONCLUSIVE").upper()
        offensive_verdict = _upper(dc, "offensive_verdict")
        if not offensive_verdict and final_verdict in {"CONFIRMED", "CONFIRMED_HIGH_CONFIDENCE"}:
            offensive_verdict = "CONFIRMED"
        reporting_verdict = _upper(dc, "reporting_verdict")
        if not reporting_verdict:
            if final_verdict == "CONFIRMED":
                reporting_verdict = "REPORT_READY"
            elif final_verdict == "CONFIRMED_HIGH_CONFIDENCE":
                reporting_verdict = "NEEDS_MORE_EVIDENCE"
        row={
            "candidate_id":cid,
            "execution_status":_status(ex),
            "replay_status":_status(rp),
            "proof_status":_status(pr),
            "decision_status":_status(dc),
            "final_verdict": final_verdict,
            "offensive_verdict": offensive_verdict or "INCONCLUSIVE",
            "reporting_verdict": reporting_verdict or "NEEDS_MORE_EVIDENCE",
            "reason": str((dc or pr or rp or ex or {}).get("reason") or "reason_missing"),
            "evidence_refs": sorted(set(refs)),
            "has_execution": bool(ex), "has_replay": bool(rp), "has_proof": bool(pr), "has_decision": bool(dc),
            "evidence_backed": bool(refs) and bool(ex or rp or pr),
        }
        if not row["evidence_backed"]: lost.append(cid)
        table.append(row)
    counters={
        "execution_results":len(exec_rows),"replay_results":len(replay_rows),"proof_results":len(proof_rows),"decision_results":len(decision_rows),"final_rows":len(table),
        "lost_evidence":len(lost),"final_executed_count":sum(1 for r in table if r["execution_status"] not in {"missing","blocked","dry_run"}),
        "confirmed_impact":sum(1 for r in table if _confirmed_impact_status(r)),
        "confirmed_proof":sum(1 for r in table if _confirmed_proof_status(r)),
        "confirmed_high_confidence":sum(1 for r in table if r["final_verdict"]=="CONFIRMED_HIGH_CONFIDENCE"),
        "confirmed":sum(1 for r in table if _confirmed_impact_status(r)),
        "refuted":sum(1 for r in table if r["final_verdict"]=="REFUTED"),
        "inconclusive":sum(1 for r in table if r["final_verdict"]=="INCONCLUSIVE"),
        "blocked":sum(1 for r in table if r["final_verdict"] in {"BLOCKED_BY_SCOPE","BLOCKED_BY_SAFETY"} or r["execution_status"]=="blocked"),
    }
    result={"generated_at":time.time(),"source":"final_aggregator","counters":counters,"lost_evidence_ids":lost,"rows":table,"single_source_of_truth":True}
    if reports_dir:
        p=Path(reports_dir); p.mkdir(parents=True,exist_ok=True)
        (p/FINAL_TRUTH_TABLE_NAME).write_text(json.dumps(result,indent=2,ensure_ascii=False,default=str),encoding="utf-8")
    return result

def load_and_aggregate(reports_dir: str|Path="data/reports") -> dict[str, Any]:
    p=Path(reports_dir)
    def read(name, default):
        try: return json.loads((p/name).read_text(encoding='utf-8'))
        except Exception: return default
    lifecycle = read('EXECUTABLE_TASK_LIFECYCLE.json', {})
    lifecycle_exec = read('LIFECYCLE_EXECUTION_RESULTS.json', {})
    lifecycle_decisions = read('LIFECYCLE_DECISIONS.json', {})
    exec_src = lifecycle_exec or read('REPLAY_EXECUTION_RESULTS.json', {})
    proof_src = {'proofs': [r.get('proof') for r in (lifecycle.get('rows') or []) if isinstance(r, dict) and r.get('proof')]} if lifecycle else read('PROOF_CONTRACTS.json', {})
    decision_src = lifecycle_decisions or read('DECISIONS.json', {})
    replay_src = read('CROSS_ROLE_REPLAY_MATRIX.json', {})
    return aggregate_final_truth(exec_src, replay_src, proof_src, decision_src, reports_dir=p)
