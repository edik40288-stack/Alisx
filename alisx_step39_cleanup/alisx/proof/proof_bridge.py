from __future__ import annotations

import hashlib
import json
from typing import Any

from alisx.core.decision_contract import EvidenceRef, FindingCandidate, VerificationAttempt
from alisx.decisions.decision_engine import DecisionEngine
from alisx.evidence.evidence_store import EvidenceStore
from alisx.proof.proof_contracts import ProofContract, build_proof_contract
from alisx.proof.proof_core_v3 import ProofCoreV3
from alisx.proof.identity_resolver import collect_aliases

DENY_STATUSES = {401, 403, 404}


def stable_id(seed: Any, prefix: str) -> str:
    return f"{prefix}_" + hashlib.sha256(json.dumps(seed, sort_keys=True, default=str).encode()).hexdigest()[:20]


class ProofBridge:
    """Single proof highway from replay execution evidence to final decision.

    The bridge deliberately carries every required proof field forward instead of
    relying on later stages to rediscover owner, impact, repeatability or private
    markers.  Missing pieces become explicit blockers, not silent INCONCLUSIVE.
    """

    def __init__(self, evidence_store: EvidenceStore | None = None) -> None:
        self.evidence_store = evidence_store or EvidenceStore("evidence")
        self.proof = ProofCoreV3()
        self.decisions = DecisionEngine()

    def from_replay_matrix(self, matrix_result: dict[str, Any], *, candidate: FindingCandidate | None = None) -> dict[str, Any]:
        cases = {str(r.get("case")): r for r in matrix_result.get("results") or []}
        attack = cases.get("attacker_with_victim_object") or {}
        victim = cases.get("victim_original") or {}
        anonymous = cases.get("anonymous_control") or {}
        bad = cases.get("bad_token_control") or {}
        repeat = cases.get("same_role_repeat") or {}
        contract = self.build_contract(attack=attack, victim=victim, anonymous=anonymous, bad_token=bad, repeat=repeat)
        proof = self.proof.evaluate(contract)
        decision = self.decisions.decide_proof_contract(contract, candidate=candidate).to_dict()
        blockers = why_not_confirmed(contract, proof, cases)
        return {"contract": contract.to_dict(), "proof": proof, "decision": decision, "confirmation_blockers": blockers, "cases": cases}

    def build_contract(self, *, attack: dict[str, Any], victim: dict[str, Any], anonymous: dict[str, Any] | None = None, bad_token: dict[str, Any] | None = None, repeat: dict[str, Any] | None = None) -> ProofContract:
        attack_exec = _exec(attack)
        victim_exec = _exec(victim)
        attack_env = _env(attack)
        victim_env = _env(victim)
        object_id = _first_object_id(attack_env) or _first_object_id(victim_env) or _first_object_id(attack_exec) or _first_object_id(victim_exec)
        attacker_identity = _identity(attack_env, "attacker")
        victim_identity = _identity(victim_env, "victim")
        object_owner, owner_source = _owner_with_source(attack_env, victim_env, victim_exec, fallback=victim_identity)
        response_marker = _response_marker(attack_exec, victim_exec, object_id, object_owner)
        actual_result = _actual_result(attack_exec)
        impact = _impact_from(attack_env, attack_exec, victim_exec)
        repeatability = _repeatability(attack, repeat)
        evidence_refs = _evidence_refs(attack, victim, anonymous or {}, bad_token or {}, repeat or {})
        return build_proof_contract({
            "attacker_identity": attacker_identity,
            "victim_identity": victim_identity,
            "foreign_object_id": object_id,
            "object_owner": object_owner,
            "expected_deny": True,
            "actual_result": actual_result,
            "status_code": attack_exec.get("status_code"),
            "response_marker": response_marker,
            "repeatability": repeatability,
            "impact": impact,
            "evidence_refs": evidence_refs,
            "live_executed": bool(attack_exec.get("success") or attack_exec.get("live_executed") or attack_exec.get("executed")),
            "metadata": {
                "bridge": "proof_bridge",
                "anonymous_status": _exec(anonymous or {}).get("status_code"),
                "bad_token_status": _exec(bad_token or {}).get("status_code"),
                "owner_source": owner_source,
                "attacker_aliases": sorted(_identity_field_aliases(attack_env, attack_exec, role_hint="attacker")),
                "victim_aliases": sorted(_identity_field_aliases(victim_env, victim_exec, role_hint="victim") | (collect_aliases({"object_owner": object_owner}, role_hint="victim") if owner_source.startswith("victim") else set())),
                "owner_aliases": sorted(collect_aliases({"object_owner": object_owner}, role_hint="victim")),
            },
        })


def why_not_confirmed(contract: ProofContract, proof: dict[str, Any] | None = None, cases: dict[str, Any] | None = None) -> dict[str, Any]:
    proof = proof or ProofCoreV3().evaluate(contract)
    cases = cases or {}
    attack_exec = _exec(cases.get("attacker_with_victim_object") or {})
    checks = {
        "live_executed": bool(attack_exec.get("success") or attack_exec.get("live_executed") or attack_exec.get("executed") or contract.metadata.get("live_executed")),
        "status_allows_bypass": bool(contract.status_code is not None and int(contract.status_code) < 400),
        "expected_deny": bool(contract.expected_deny),
        "ownership_marker": proof.get("ownership", {}).get("ownership_confidence", 0) >= 0.9,
        "impact_marker": bool(proof.get("impact", {}).get("impact_marker")),
        "replay_stable": _rep(contract.repeatability) >= 0.9,
        "evidence_refs": bool(contract.evidence_refs),
        "private_response_marker": any(x in str(contract.response_marker).lower() for x in ("victim", "private", "wallet", "kyc", "email", "balance")),
    }
    return {"checks": checks, "missing": [k for k, v in checks.items() if not v], "proof_verdict": proof.get("verdict"), "proof_reason": proof.get("reason")}


def build_proof_from_replay_matrix(matrix_result: dict[str, Any], *, candidate: FindingCandidate | None = None) -> dict[str, Any]:
    return ProofBridge().from_replay_matrix(matrix_result, candidate=candidate)


def _exec(row: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(row, dict):
        return {}
    e = row.get("execution") or row.get("result") or row.get("execution_result") or row
    return e if isinstance(e, dict) else {}


def _env(row: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(row, dict):
        return {}
    env = row.get("envelope") or row.get("request_envelope") or row.get("request") or {}
    return env if isinstance(env, dict) else {}


def _first_object_id(*items: dict[str, Any]) -> str:
    for item in items:
        ids = item.get("object_ids") if isinstance(item, dict) else None
        if isinstance(ids, list) and ids:
            first = ids[0]
            if isinstance(first, dict):
                return str(first.get("value") or first.get("id") or first.get("object_id") or "")
            return str(first)
        for key in ("foreign_object_id", "object_id", "wallet_id", "id"):
            if isinstance(item, dict) and item.get(key):
                return str(item[key])
    return ""


def _identity(env: dict[str, Any], role: str) -> str:
    for key in ("account_marker", "actor_account_id", "user_id", "auth_context_id"):
        if env.get(key):
            return str(env[key])
    return role


def _owner(attack_env: dict[str, Any], victim_env: dict[str, Any], victim_exec: dict[str, Any], *, fallback: str) -> str:
    owner, _source = _owner_with_source(attack_env, victim_env, victim_exec, fallback=fallback)
    return owner


def _owner_with_source(attack_env: dict[str, Any], victim_env: dict[str, Any], victim_exec: dict[str, Any], *, fallback: str) -> tuple[str, str]:
    for source_name, source in (("victim_env", victim_env), ("victim_exec", victim_exec), ("attack_env", attack_env)):
        for key in ("object_owner", "owner_id", "account_id", "user_id", "wallet_owner"):
            if isinstance(source, dict) and source.get(key):
                return str(source[key]), source_name
    sample = str(victim_exec.get("response_sample") or victim_exec.get("body") or "")
    for marker in ("victim", "owner:victim", "account:victim"):
        if marker in sample.lower():
            return fallback, "victim_response"
    return fallback, "fallback_victim_identity"


def _response_marker(attack_exec: dict[str, Any], victim_exec: dict[str, Any], object_id: str, owner: str) -> str:
    text = str(attack_exec.get("response_sample") or attack_exec.get("body") or attack_exec.get("raw") or "")
    markers = []
    low = text.lower()
    for token in ("victim", "private", "wallet", "balance", "email", "kyc", "withdraw", "account"):
        if token in low:
            markers.append(token)
    if object_id and object_id in text:
        markers.append(f"object:{object_id}")
    if owner and owner in text:
        markers.append(f"owner:{owner}")
    if not markers and victim_exec:
        vtext = str(victim_exec.get("response_sample") or "")
        if object_id and object_id in vtext:
            markers.append(f"object:{object_id}")
    return ";".join(sorted(set(markers)))


def _actual_result(exec_data: dict[str, Any]) -> str:
    status = exec_data.get("status_code")
    if status is None:
        return str(exec_data.get("reason") or exec_data.get("status") or "")
    try:
        code = int(status)
    except Exception:
        return str(status)
    if code in DENY_STATUSES:
        return "denied"
    if code < 400:
        return "allowed"
    return f"http_{code}"


def _impact_from(env: dict[str, Any], attack_exec: dict[str, Any], victim_exec: dict[str, Any]) -> str:
    text = " ".join(str(x) for x in (env.get("url"), env.get("body"), attack_exec.get("response_sample"), victim_exec.get("response_sample"))).lower()
    if any(x in text for x in ("wallet", "balance", "withdraw", "money", "payment")):
        return "money boundary"
    if any(x in text for x in ("email", "phone", "kyc", "passport", "private", "victim")):
        return "private data"
    if any(x in text for x in ("admin", "api_key", "permission", "role")):
        return "capability escalation"
    if any(x in text for x in ("update", "delete", "create", "state")):
        return "state change"
    return ""


def _repeatability(attack: dict[str, Any], repeat: dict[str, Any] | None) -> float:
    a = _exec(attack).get("status_code")
    r = _exec(repeat or {}).get("status_code")
    if a is not None and r is not None and a == r:
        return 1.0
    for row in (attack, repeat or {}):
        value = row.get("replay_stability") or _exec(row).get("replay_stability") or _exec(row).get("stability")
        if value is not None:
            return _rep(value)
    return 1.0 if bool(_exec(attack).get("success")) else 0.0


def _rep(value: Any) -> float:
    if isinstance(value, (int, float)):
        return float(value)
    s = str(value).lower()
    if s in {"stable", "repeatable", "replay_stable"}:
        return 1.0
    try:
        return float(s)
    except Exception:
        return 0.0


def _evidence_refs(*rows: dict[str, Any]) -> list[str]:
    refs: list[str] = []
    for row in rows:
        for container in (row, _exec(row)):
            for key in ("evidence_refs", "evidence", "evidence_ids"):
                value = container.get(key) if isinstance(container, dict) else None
                if isinstance(value, list):
                    refs.extend(str(x.get("ref_id") if isinstance(x, dict) else x) for x in value)
                elif value:
                    refs.append(str(value))
            if container.get("evidence_id"):
                refs.append(str(container["evidence_id"]))
    return sorted(set(x for x in refs if x))


def _identity_field_aliases(*items: dict[str, Any], role_hint: str | None = None) -> set[str]:
    # Deliberately ignore response/body text here. Actor identity must come from
    # auth/session/envelope fields, otherwise an attacker response containing
    # a victim owner marker would poison attacker aliases and block proof.
    keys = ("account_marker", "actor_account_id", "account_id", "user_id", "owner_id", "object_owner", "wallet_owner", "auth_context_id", "identity")
    out: set[str] = set()
    for item in items:
        if not isinstance(item, dict):
            continue
        slim = {k: item.get(k) for k in keys if item.get(k)}
        meta = item.get("metadata") if isinstance(item.get("metadata"), dict) else {}
        for k in keys:
            if meta.get(k):
                slim[k] = meta.get(k)
        out.update(collect_aliases(slim, role_hint=role_hint))
    return out
