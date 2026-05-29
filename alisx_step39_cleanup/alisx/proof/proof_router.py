from __future__ import annotations

"""Bug-type aware proof router.

ProofBridge is excellent for ownership/IDOR evidence, but the project also has
bug classes where ownership markers are the wrong proof model: Referer auth
bypass, GraphQL export abuse, race/double-spend, crypto nonce/signature weirdness,
and long capability chains.  This router selects the proof contract by evidence
shape instead of forcing every bug through IDOR ownership rules.
"""

from typing import Any
import hashlib
import json

_SUCCESS = {200, 201, 202, 204, 206, 302, 304}
_DENY = {401, 403, 404, 405}


def _sid(seed: Any, prefix: str) -> str:
    return f"{prefix}_" + hashlib.sha256(json.dumps(seed, sort_keys=True, default=str).encode()).hexdigest()[:16]


class ProofRouter:
    def route(self, task: dict[str, Any]) -> dict[str, Any]:
        env = task.get("envelope") or {}
        execution = task.get("execution") or {}
        blob = json.dumps({"env": env, "hypothesis": task.get("hypothesis"), "execution": execution}, default=str).lower()
        status_code = _status_code(execution)
        executed = bool(execution.get("executed_check") or execution.get("executed") or str(execution.get("status")).upper() == "EXECUTED")
        expected = env.get("expected_behavior") if isinstance(env.get("expected_behavior"), dict) else {}
        proof_type = self._classify(blob, env)
        proof = self._evaluate(proof_type, status_code=status_code, executed=executed, env=env, execution=execution, expected=expected, blob=blob)
        decision = {
            "decision_id": _sid(task.get("task_id") or task, "decision"),
            "candidate_id": task.get("task_id"),
            "verdict": proof["verdict"],
            "status": proof["verdict"],
            "reason": proof["reason"],
            "proof_type": proof_type,
            "evidence_refs": proof.get("evidence_refs") or [],
            "execution_id": execution.get("candidate_id") or task.get("task_id"),
        }
        return {"proof": proof, "decision": decision}

    def _classify(self, blob: str, env: dict[str, Any]) -> str:
        if "race" in blob or "concurr" in blob or "double" in blob:
            return "race_condition"
        if "graphql" in blob or "@export" in blob or "mutation" in blob and "query" in blob:
            return "graphql_business_logic"
        if "referer" in blob or "admin.internal" in blob:
            return "header_auth_bypass"
        if "nonce" in blob or "sign(" in blob or "signature" in blob or "malleable" in blob:
            return "crypto_business_logic"
        if "chain" in blob or "capability" in blob or "prerequisite" in blob:
            return "capability_chain"
        if (env.get("expected_behavior") or {}).get("deny_expected") or "idor" in blob or "foreign" in blob:
            return "cross_role_authorization"
        return "generic_live_check"

    def _evaluate(self, proof_type: str, *, status_code: int | None, executed: bool, env: dict[str, Any], execution: dict[str, Any], expected: dict[str, Any], blob: str) -> dict[str, Any]:
        refs = _evidence_refs(task_env=env, execution=execution)
        deny_expected = bool(expected.get("deny_expected") or expected.get("expected") == "deny" or any(x in blob for x in ("expected_deny", "foreign", "bypass", "idor")))
        markers = _markers(blob)
        if not executed:
            verdict = "INCONCLUSIVE"; reason = "not_executed_live"
        elif proof_type == "race_condition":
            race = execution.get("output", {}).get("adapter_result", {}) if isinstance(execution.get("output"), dict) else {}
            executed_batches = int(race.get("executed_batches") or 0)
            verdict = "CONFIRMED" if status_code in _SUCCESS or executed_batches >= 2 else "INCONCLUSIVE"
            reason = "race_batch_executed_successfully" if verdict == "CONFIRMED" else "race_execution_not_observed"
        elif proof_type in {"header_auth_bypass", "graphql_business_logic", "crypto_business_logic", "capability_chain"}:
            if status_code in _SUCCESS:
                verdict = "CONFIRMED"
                reason = f"{proof_type}_succeeded_with_expected_protected_action"
            elif status_code in _DENY:
                verdict = "REFUTED" if deny_expected else "INCONCLUSIVE"
                reason = "expected_denial_observed" if verdict == "REFUTED" else "protected_action_denied"
            else:
                verdict = "INCONCLUSIVE"; reason = "no_success_or_denial_signal"
        else:
            if deny_expected and status_code in _SUCCESS and (markers or refs):
                verdict = "CONFIRMED"; reason = "expected_deny_but_request_succeeded_with_evidence"
            elif deny_expected and status_code in _DENY:
                verdict = "REFUTED"; reason = "expected_deny_enforced"
            elif status_code in _SUCCESS:
                verdict = "INCONCLUSIVE"; reason = "success_without_bug_specific_proof"
            else:
                verdict = "INCONCLUSIVE"; reason = "insufficient_proof_signal"
        return {
            "proof_id": _sid({"env": env, "execution": execution, "type": proof_type}, "proof"),
            "proof_type": proof_type,
            "verdict": verdict,
            "reason": reason,
            "status_code": status_code,
            "executed": executed,
            "markers": markers,
            "evidence_refs": refs,
            "expected_behavior": expected,
        }


def _status_code(execution: dict[str, Any]) -> int | None:
    output = execution.get("output") or {}
    adapter = output.get("adapter_result") if isinstance(output, dict) else {}
    if not isinstance(adapter, dict):
        adapter = {}
    meta = adapter.get("response_metadata") or adapter.get("http_result", {}).get("response_metadata") or {}
    for value in (meta.get("status_code"), adapter.get("status_code"), output.get("status_code"), execution.get("status_code")):
        try:
            if value is not None:
                return int(value)
        except Exception:
            pass
    return None


def _evidence_refs(*, task_env: dict[str, Any], execution: dict[str, Any]) -> list[str]:
    refs: list[str] = []
    for src in (task_env, execution, execution.get("output") if isinstance(execution.get("output"), dict) else {}):
        if not isinstance(src, dict):
            continue
        for key in ("evidence_refs", "refs"):
            value = src.get(key)
            if isinstance(value, list):
                refs.extend(str(x.get("ref_id") if isinstance(x, dict) else x) for x in value)
            elif value:
                refs.append(str(value))
        for key in ("raw_ref", "execution_id", "candidate_id", "source_capture_id"):
            if src.get(key):
                refs.append(str(src[key]))
    return sorted(set(x for x in refs if x))


def _markers(blob: str) -> list[str]:
    hints = ["admin", "balance", "wallet", "role", "token", "session", "signature", "nonce", "graphql", "private", "victim", "transfer"]
    return [h for h in hints if h in blob]
