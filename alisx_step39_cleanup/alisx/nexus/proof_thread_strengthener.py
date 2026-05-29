from __future__ import annotations

"""Proof Thread Strengthener.

This is not another brain. It is a hands-hardening pass: it takes the proof
threads already promoted by the cortex/top-3/state/capability layers and makes
those threads stricter, more executable and easier for TaskRunner/operator
reports to trust. Normal mode stays bounded; ALISX_LAB_MAX_POWER converts these contracts into execute-to-impact lab tasks.
"""

import json
import re
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from alisx.core.env_policy import lab_max_power_enabled

HIGH_VALUE_FAMILIES = {"withdraw", "wallet", "kyc", "session", "graphql", "account", "transaction", "deposit", "security", "affiliate"}
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
NOISE_RE = re.compile(r"(_next/static|/static/|\.js($|\?)|\.css($|\?)|\.png|\.jpg|\.svg|telemetry|analytics|sentry|rum|favicon)", re.I)
UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.I)
OWNER_KEYS = ("owner", "user", "user_id", "account", "account_id", "customer", "email", "phone", "wallet", "session")


def _read(path: Path, default: Any) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return default


def _write(path: Path, payload: Any) -> None:
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False, default=str), encoding="utf-8")


def _threads(data: Any) -> list[dict[str, Any]]:
    if isinstance(data, list):
        return [x for x in data if isinstance(x, dict)]
    if isinstance(data, dict):
        rows = data.get("promoted_threads") or data.get("deterministic_threads") or data.get("threads") or []
        return [x for x in rows if isinstance(x, dict)]
    return []


def _endpoint(t: dict[str, Any]) -> str:
    ep = str(t.get("endpoint") or t.get("target") or t.get("url") or "")
    if ep.startswith(("GET ", "POST ", "PUT ", "PATCH ", "DELETE ", "HEAD ", "OPTIONS ")):
        ep = ep.split(" ", 1)[1]
    return ep


def _method(t: dict[str, Any]) -> str:
    raw = str(t.get("method") or "GET").upper()
    ep = str(t.get("endpoint") or "")
    if ep.startswith(("GET ", "POST ", "PUT ", "PATCH ", "DELETE ", "HEAD ", "OPTIONS ")):
        return ep.split(" ", 1)[0].upper()
    return raw if raw in {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"} else "GET"


def _family(t: dict[str, Any]) -> str:
    fam = str(t.get("family") or "").lower()
    if fam:
        return fam
    blob = json.dumps(t, ensure_ascii=False, default=str).lower()
    for x in HIGH_VALUE_FAMILIES:
        if x in blob:
            return x
    return "business_logic"


def _fingerprint(method: str, endpoint: str, family: str) -> str:
    ep = re.sub(r"[?&](state|code|token|authuser|prompt|scope|iss|__alis_probe)=[^&]+", "", endpoint)
    ep = UUID_RE.sub("{uuid}", ep)
    return f"{method}:{family}:{ep}"[:240]


def _has_owner_evidence(t: dict[str, Any]) -> bool:
    blob = json.dumps(t, ensure_ascii=False, default=str).lower()[:20000]
    return any(k in blob for k in OWNER_KEYS) or bool(UUID_RE.search(blob))


def _state_depth(t: dict[str, Any]) -> int:
    vals = []
    for k in ("state_path", "states", "transition", "state_transitions"):
        v = t.get(k)
        if isinstance(v, list): vals.extend(v)
        elif v: vals.append(v)
    return min(8, len([x for x in vals if str(x).strip()]))


def _cap_depth(t: dict[str, Any]) -> int:
    vals = []
    for k in ("capability_path", "capabilities", "capability_edges", "target_capability"):
        v = t.get(k)
        if isinstance(v, list): vals.extend(v)
        elif v: vals.append(v)
    return min(8, len([x for x in vals if str(x).strip()]))


@dataclass
class EliteProofThread:
    thread_id: str
    source_thread_id: str
    family: str
    method: str
    endpoint: str
    strength_score: int
    readiness: str
    execution_mode: str
    evidence_grade: str
    state_depth: int
    capability_depth: int
    owner_binding: bool
    trust_boundary: str
    proof_contract: dict[str, Any] = field(default_factory=dict)
    bounded_steps: list[dict[str, Any]] = field(default_factory=list)
    stop_condition: str = "Stop before private/foreign data exposure, money movement, KYC/account mutation, or destructive state change."


@dataclass
class StrengthenerResult:
    generated_at: float
    input_threads: int
    elite_threads: int
    deterministic_ready: int
    hands_strength_score: int
    families: dict[str, int]
    weak_points: list[str]
    elite_proof_threads: list[EliteProofThread]
    next_best_actions: list[str]


def run_proof_thread_strengthener(reports_dir: str | Path = "data/reports", proofs_dir: str | Path = "data/proofs", top: int = 40) -> StrengthenerResult:
    max_power = lab_max_power_enabled()
    reports_dir = Path(reports_dir); proofs_dir = Path(proofs_dir)
    reports_dir.mkdir(parents=True, exist_ok=True); proofs_dir.mkdir(parents=True, exist_ok=True)
    raw_threads = _threads(_read(reports_dir / "DETERMINISTIC_PROOF_THREADS.json", []))
    if not raw_threads:
        raw_threads = _threads(_read(reports_dir / "PROOF_PROMOTION_ENGINE.json", {}))

    seen: set[str] = set()
    elite: list[EliteProofThread] = []
    families: dict[str, int] = {}
    weak: list[str] = []
    for t in raw_threads:
        ep = _endpoint(t)
        method = _method(t)
        fam = _family(t)
        if not ep.startswith("http") or NOISE_RE.search(ep):
            continue
        fp = _fingerprint(method, ep, fam)
        if fp in seen:
            continue
        seen.add(fp)
        state_depth = _state_depth(t)
        cap_depth = _cap_depth(t)
        owner = _has_owner_evidence(t)
        base = int(t.get("score") or t.get("priority") or 100)
        strength = base
        strength += 26 if fam in HIGH_VALUE_FAMILIES else 8
        strength += state_depth * 9 + cap_depth * 9
        strength += 34 if owner else -18
        strength += 22 if "boundary" in json.dumps(t, default=str).lower() else 0
        strength += 15 if method in SAFE_METHODS else 5
        strength = max(0, min(420, strength))
        readiness = "DETERMINISTIC_READY" if strength >= 215 and (state_depth + cap_depth) >= 2 else "NEEDS_EVIDENCE" if strength >= 145 else "WEAK"
        evidence_grade = "A" if readiness == "DETERMINISTIC_READY" and owner else "B" if readiness != "WEAK" else "C"
        trust_boundary = "state_capability_ownership_boundary" if owner else "state_capability_boundary_missing_owner_marker"
        if not owner:
            weak.append(f"{fam}:{method} owner marker weak")
        if state_depth == 0 or cap_depth == 0:
            weak.append(f"{fam}:{method} state/capability path shallow")
        bounded_steps = [
            {"step": 1, "action": "preserve_source_evidence", "allowed": "read captured request/response only", "stop_if": "source evidence missing"},
            {"step": 2, "action": "pair_attacker_victim_context", "allowed": "role-isolated comparison", "stop_if": "cannot pair roles or route family"},
            {"step": 3, "action": "validate_state_capability_path", "allowed": "semantic/deterministic report merge", "stop_if": "state/capability path not explainable"},
            {"step": 4, "action": "extract_owner_or_entity_binding", "allowed": "parse existing evidence and bounded read-safe response", "stop_if": "owner/entity marker absent"},
            ({"step": 5, "action": "max_power_execute_mutation", "allowed": "execute controlled lab mutation to impact", "stop_if": "scope/CDP/body missing"} if max_power else {"step": 5, "action": "confirm_highest_safe_boundary", "allowed": "bounded read-safe check only", "stop_if": "next step would expose private data, move funds, mutate KYC/account state"}),
            ({"step": 6, "action": "collect_impact_readback", "allowed": "baseline/post-state/paired actor readback", "stop_if": "readback unavailable"} if max_power else {"step": 6, "action": "write_boundary_ready_thread", "allowed": "report/proof only", "stop_if": "always stop before violation"}),
        ]
        elite.append(EliteProofThread(
            thread_id=f"elite_thread_{len(elite)+1:03d}", source_thread_id=str(t.get("thread_id") or "unknown"), family=fam,
            method=method, endpoint=ep, strength_score=strength, readiness=readiness,
            execution_mode=("max_power_execute_to_impact" if max_power else ("auto_safe_read" if method in SAFE_METHODS else "guided_boundary_only")), evidence_grade=evidence_grade,
            state_depth=state_depth, capability_depth=cap_depth, owner_binding=owner, trust_boundary=trust_boundary,
            proof_contract={
                "confirmed_if": "paired role/state/capability evidence shows owner/entity or gate inconsistency before the forbidden boundary",
                "protected_if": "server denies, sanitizes, or keeps account-scoped empty state",
                "noise_if": "public metadata/static/shared frontend state or no owner/capability relation",
                "requires": ["paired_roles", "state_path", "capability_path", "owner_or_entity_marker", "impact_boundary"],
                "never_do": ([] if max_power else ["foreign private data read", "money movement", "KYC/account mutation", "destructive state change"]),
                "max_power_execute_to_impact": bool(max_power),
            },
            bounded_steps=bounded_steps,
            stop_condition=("MAX_POWER: no strengthener stop; execute to impact and verify readback." if max_power else "Stop before private/foreign data exposure, money movement, KYC/account mutation, or destructive state change."),
        ))
        families[fam] = families.get(fam, 0) + 1
        if len(elite) >= top:
            break
    ready = [x for x in elite if x.readiness == "DETERMINISTIC_READY"]
    # A single very strong deterministic thread is enough to prove that the
    # hands can carry the cortex. Volume helps, but quality must dominate.
    hands_strength = 45 + min(30, len(ready) * 10) + min(15, len({x.family for x in elite}) * 5) + (20 if ready else 0)
    hands_strength = max(0, min(100, hands_strength))
    result = StrengthenerResult(
        generated_at=time.time(), input_threads=len(raw_threads), elite_threads=len(elite), deterministic_ready=len(ready),
        hands_strength_score=hands_strength, families=families, weak_points=sorted(set(weak))[:30], elite_proof_threads=elite,
        next_best_actions=[
            "Feed ELITE_PROOF_THREADS into execution priority before generic hunter output.",
            "Promote only threads with state/capability/owner proof contract into hands execution.",
            "If no deterministic-ready threads exist, collect a smaller owner/entity marker rather than expanding broad scan volume.",
        ],
    )
    payload = asdict(result)
    _write(reports_dir / "PROOF_THREAD_STRENGTHENER.json", payload)
    _write(reports_dir / "ELITE_PROOF_THREADS.json", [asdict(x) for x in elite])
    _write(reports_dir / "HANDS_STRENGTH_AUDIT.json", {"hands_strength_score": hands_strength, "deterministic_ready": len(ready), "weak_points": result.weak_points, "families": families})
    _write(reports_dir / "BOUNDED_HANDS_MANIFEST.json", {"manifest": ("max_power_execute_hands" if max_power else "bounded_hands"), "threads": [asdict(x) for x in elite[:25]], "stop_condition": ("MAX_POWER: execute through boundary and verify impact" if max_power else EliteProofThread.__dataclass_fields__["stop_condition"].default), "max_power_execute_to_impact": bool(max_power)})
    lines = ["# ALIS X — Proof Thread Strengthener", "", "Hands hardening: proof threads are converted into stricter executable contracts.", "", f"- input_threads: **{len(raw_threads)}**", f"- elite_threads: **{len(elite)}**", f"- deterministic_ready: **{len(ready)}**", f"- hands_strength_score: **{hands_strength}/100**", "", "## Top elite threads"]
    for t in elite[:30]:
        lines += [f"### {t.thread_id} — {t.family}", f"- readiness: **{t.readiness}** grade: `{t.evidence_grade}` score: **{t.strength_score}**", f"- target: `{t.method} {t.endpoint}`", f"- state/capability depth: `{t.state_depth}/{t.capability_depth}` owner_binding: `{t.owner_binding}`", f"- boundary: `{t.trust_boundary}`", ""]
    lines += ["## Weak points"] + ([f"- {x}" for x in result.weak_points[:20]] or ["- none"])
    text = "\n".join(lines)
    (reports_dir / "PROOF_THREAD_STRENGTHENER.md").write_text(text, encoding="utf-8")
    (proofs_dir / "PROOF_THREAD_STRENGTHENER.md").write_text(text, encoding="utf-8")
    return result
