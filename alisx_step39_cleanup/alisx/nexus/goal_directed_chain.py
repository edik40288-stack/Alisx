from __future__ import annotations

"""Goal-directed chain planner for multi-step business-logic validation.

The previous planner was good at single terminal mutations but weak at long
business chains: it treated the first local transition as the goal and did not
carry all obtained capabilities forward.  This version builds a small
exploitation graph from captured traffic:

    captured artifact -> capability -> prerequisite -> terminal slot

A plan is only emitted when the final wire request contains concrete
victim-owned resource values and concrete attacker-owned control/capability
values.  No metadata-only checks are considered executable.
"""

import copy
import hashlib
import json
import re
from dataclasses import asdict, dataclass, field
from typing import Any
from urllib.parse import urlsplit, urlunsplit, parse_qsl, urlencode

from alisx.nexus.route_inference import looks_like_opaque_id, looks_like_business_id

RESOURCE_RE = re.compile(r"(wallet|quote|hold|order|case|node|resource|subject|intent|approval|flow|policy|template|scope|permission|key|api[_-]?key|account|user|kyc|balance|fund|asset|withdraw|transfer)", re.I)
CONTROL_RE = re.compile(r"(challenge|beneficiary|destination|recipient|address|binding|actor|proof|nonce|verifier|signature|device|step|client|mfa|otp|csrf|session|token|confirm|factor|rule|condition|batch|commit)", re.I)
TERMINAL_RE = re.compile(r"(finalize|submit|commit|release|approve|confirm|execute|withdraw|transfer|attach|apply|grant|enable|disable|settle|complete)", re.I)
PREP_RE = re.compile(r"(create|prepare|init|start|begin|challenge|bind|quote|beneficiary|destination|device|proof|step|draft|intent|hold|reserve|policy|rule|batch)", re.I)
ID_KEY_RE = re.compile(r"(^id$|_id$|Id$|ref$|Ref$|uuid|object|wallet|quote|hold|order|case|node|resource|subject|intent|approval|flow|policy|template|scope|permission|key|account|user|owner|challenge|beneficiary|destination|binding|actor|proof|nonce|device|step|factor|rule|condition|batch|commit)", re.I)
OWNER_RE = re.compile(r"(owner|account|user|actor|subject|tenant|member)", re.I)


@dataclass
class ChainArtifact:
    value: str
    path: str
    role: str
    kind: str
    source_capture_id: str = ""
    source_url: str = ""
    method: str = "GET"
    step_index: int = 0
    confidence: float = 0.75
    produced_by: str = ""
    hint: str = ""


@dataclass
class Capability:
    capability_id: str
    name: str
    role: str
    artifacts: list[ChainArtifact] = field(default_factory=list)
    source_capture_id: str = ""
    step_index: int = 0
    unlocks: list[str] = field(default_factory=list)
    confidence: float = 0.75


@dataclass
class TerminalSlot:
    path: str
    old_value: str
    hint: str
    slot_type: str  # resource|control|unknown


@dataclass
class GoalChainPlan:
    plan_id: str
    terminal_goal: str
    chain_steps: list[dict[str, Any]] = field(default_factory=list)
    replay_envelope: dict[str, Any] = field(default_factory=dict)
    prerequisite_artifacts: list[dict[str, Any]] = field(default_factory=list)
    capabilities: list[dict[str, Any]] = field(default_factory=list)
    materialization: dict[str, Any] = field(default_factory=dict)
    expected_behavior: dict[str, Any] = field(default_factory=dict)
    why: str = ""


def build_goal_directed_chain_plans(envelopes: list[dict[str, Any]], *, max_plans: int = 20) -> list[dict[str, Any]]:
    """Build executable terminal plans from a blind multi-step flow.

    The algorithm intentionally avoids target-specific ground truth:
    1. collect all opaque/business identifiers from URL/body/graphql/response;
    2. infer whether each artifact is a victim resource or attacker control;
    3. build capabilities from attacker preparation steps and victim resources;
    4. inspect terminal attacker requests and enumerate their ID slots;
    5. materialize each slot with the best victim resource or attacker control;
    6. emit only plans whose final wire request really contains both sides.
    """
    envs = [copy.deepcopy(e or {}) for e in envelopes if isinstance(e, dict)]
    if not envs:
        return []

    artifacts = _collect_artifacts(envs)
    capabilities = _build_capabilities(envs, artifacts)
    attacker_controls = [a for a in artifacts if a.role == "attacker" and a.kind == "control"]
    attacker_resources = [a for a in artifacts if a.role == "attacker" and a.kind == "resource"]
    victim_resources = [a for a in artifacts if a.role == "victim" and a.kind == "resource"]

    # Empty-account exams often expose only one or two attacker controls.  Treat
    # attacker-produced opaque response artifacts from preparation steps as
    # controls if they can unlock a terminal flow.
    attacker_controls = _dedupe_artifacts(attacker_controls + _promote_attacker_prep_outputs(envs, artifacts))

    if not victim_resources or not (attacker_controls or attacker_resources):
        return []

    terminal_attackers = [e for e in envs if _role(e) == "attacker" and _is_terminal(e)]
    terminal_attackers.sort(key=_terminal_score, reverse=True)

    out: list[dict[str, Any]] = []
    seen_wire: set[str] = set()
    for terminal in terminal_attackers:
        slots = _terminal_slots(terminal)
        if not slots:
            continue

        # Try several mixes.  Strong plans keep attacker controls where the
        # workflow requires proof/challenge/binding and inject victim resources
        # only into resource/ownership slots.
        variants = _build_slot_assignments(terminal, slots, victim_resources, attacker_controls, attacker_resources)
        for assignment in variants:
            replay, mutations = _materialize_assignment(terminal, assignment)
            victim_values = [a.value for a in assignment.values() if a.role == "victim"]
            attacker_values = [a.value for a in assignment.values() if a.role == "attacker"]
            if not victim_values or not attacker_values:
                continue
            if not all(_contains(replay, v) for v in victim_values):
                continue
            if not any(_contains(replay, v) for v in attacker_values):
                continue
            wire_hash = hashlib.sha256(json.dumps({"url": replay.get("url"), "body": replay.get("body"), "graphql": replay.get("graphql")}, sort_keys=True, default=str).encode()).hexdigest()
            if wire_hash in seen_wire:
                continue
            seen_wire.add(wire_hash)

            prereq = _dedupe_artifacts(list(assignment.values()))
            chain_steps = _chain_steps_for(prereq, envs)
            caps = _capabilities_for(prereq, capabilities)
            chain_depth = max(len(chain_steps), len(caps), len(prereq))
            mat = {
                "status": "applied",
                "strategy": "goal_directed_exploitation_graph",
                "terminal_goal": _goal_name(terminal),
                "mutation_count": len(mutations),
                "mutations": mutations,
                "slot_assignments": {path: asdict(art) for path, art in assignment.items()},
                "victim_resources": [asdict(a) for a in prereq if a.role == "victim"],
                "attacker_controls": [asdict(a) for a in prereq if a.role == "attacker"],
                "capabilities": [asdict(c) for c in caps],
                "wire_contains_victim_object": True,
                "wire_contains_attacker_control": True,
                "chain_depth": chain_depth,
                "goal_persistence": True,
                "reason": "terminal replay is built from a carried capability graph, not from a local one-step mutation",
            }
            replay["role"] = "attacker"
            replay["materialized_foreign_object"] = True
            replay["replay_materialization"] = mat
            replay["attack_recipe"] = {
                "strategy": "goal_directed_state_chain",
                "strategy_v2": "goal_directed_exploitation_graph",
                "family": "multi_step_business_logic_chain",
                "description": "carries intermediate capabilities until a terminal impact action is materialized",
                "foreign_fields": [p for p, a in assignment.items() if a.role == "victim"],
                "kept_attacker_owned_fields": [p for p, a in assignment.items() if a.role == "attacker"],
                "source_modules": ["workflow", "business_logic_director", "goal_directed_chain", "object_materializer", "proof_bridge"],
            }
            replay["object_ids"] = _merge_object_ids(replay.get("object_ids"), prereq)
            replay["expected_behavior"] = {
                "check": "goal_directed_cross_role_authorization",
                "expected_status": [403, 404],
                "deny_expected": True,
                "terminal_goal": _goal_name(terminal),
                "chain_depth": chain_depth,
                "explain": "attacker executes terminal business action with victim-owned resource plus attacker-owned prerequisite capabilities",
            }
            out.append(asdict(GoalChainPlan(
                plan_id=_pid(terminal, assignment, mutations),
                terminal_goal=_goal_name(terminal),
                chain_steps=chain_steps,
                replay_envelope=replay,
                prerequisite_artifacts=[asdict(a) for a in prereq],
                capabilities=[asdict(c) for c in caps],
                materialization=mat,
                expected_behavior=replay["expected_behavior"],
                why="intermediate bugs are treated as prerequisites and carried into the final terminal action",
            )))
            if len(out) >= max_plans:
                return out
    return out


def _collect_artifacts(envs: list[dict[str, Any]]) -> list[ChainArtifact]:
    artifacts: list[ChainArtifact] = []
    for idx, env in enumerate(envs):
        role = _role(env)
        for source_name in ("url", "body", "json", "data", "graphql", "response_body", "response", "object_ids"):
            source = env.get(source_name)
            if source_name == "url":
                artifacts.extend(_extract_from_url(str(source or ""), role, env, idx))
            elif source_name == "object_ids" and isinstance(source, list):
                for item in source:
                    if isinstance(item, dict):
                        artifacts.append(_artifact(str(item.get("value") or item.get("id") or ""), str(item.get("path") or "object_ids"), role, env, idx, source_name))
                    elif item not in (None, ""):
                        artifacts.append(_artifact(str(item), "object_ids", role, env, idx, source_name))
            else:
                artifacts.extend(_extract_from_obj(source, role, env, idx, source_name))
    return _dedupe_artifacts([a for a in artifacts if a.value and _looks_id(a.value)])


def _artifact(value: str, path: str, role: str, env: dict[str, Any], step_index: int, produced_by: str = "") -> ChainArtifact:
    kind = _kind(path, value, env)
    conf = 0.96 if kind == "control" and role == "attacker" else 0.94 if kind == "resource" and role == "victim" else 0.72
    return ChainArtifact(
        value=value,
        path=path,
        role=role,
        kind=kind,
        source_capture_id=str(env.get("source_capture_id") or env.get("capture_id") or env.get("id") or ""),
        source_url=str(env.get("url") or ""),
        method=str(env.get("method") or "GET").upper(),
        step_index=step_index,
        confidence=conf,
        produced_by=produced_by,
        hint=_hint(path),
    )


def _extract_from_url(url: str, role: str, env: dict[str, Any], idx: int) -> list[ChainArtifact]:
    out: list[ChainArtifact] = []
    try:
        parts = urlsplit(url)
        segs = [s for s in parts.path.split("/") if s]
        for i, seg in enumerate(segs):
            if _looks_id(seg):
                key = segs[i - 1] if i else "path"
                out.append(_artifact(seg, f"url.path.{i}:{key}", role, env, idx, "url"))
        for k, v in parse_qsl(parts.query, keep_blank_values=True):
            if ID_KEY_RE.search(k) or _looks_id(v):
                out.append(_artifact(str(v), f"url.query.{k}", role, env, idx, "url.query"))
    except Exception:
        pass
    return out


def _extract_from_obj(obj: Any, role: str, env: dict[str, Any], idx: int, prefix: str) -> list[ChainArtifact]:
    out: list[ChainArtifact] = []
    def walk(x: Any, path: str = "") -> None:
        if isinstance(x, dict):
            for k, v in x.items():
                p = f"{path}.{k}" if path else str(k)
                if isinstance(v, (str, int)) and (ID_KEY_RE.search(str(k)) or _looks_id(v)):
                    out.append(_artifact(str(v), f"{prefix}.{p}", role, env, idx, prefix))
                walk(v, p)
        elif isinstance(x, list):
            for i, v in enumerate(x):
                walk(v, f"{path}[{i}]")
        elif isinstance(x, (str, int)) and _looks_id(x):
            out.append(_artifact(str(x), f"{prefix}.{path}", role, env, idx, prefix))
    walk(obj)
    return out


def _kind(path: str, value: str, env: dict[str, Any] | None = None) -> str:
    p = path.lower()
    blob = json.dumps({"url": (env or {}).get("url"), "method": (env or {}).get("method"), "body": (env or {}).get("body"), "graphql": (env or {}).get("graphql")}, default=str).lower()
    if CONTROL_RE.search(p):
        return "control"
    if RESOURCE_RE.search(p):
        return "resource"
    # Opaque values from attacker preparation responses are often capabilities
    # such as proof/challenge/batch refs even when the key is a bland "id".
    if env and _role(env) == "attacker" and str(env.get("method") or "GET").upper() in {"POST", "PUT", "PATCH"} and PREP_RE.search(blob):
        return "control"
    return "resource"


def _build_capabilities(envs: list[dict[str, Any]], artifacts: list[ChainArtifact]) -> list[Capability]:
    caps: list[Capability] = []
    by_capture: dict[str, list[ChainArtifact]] = {}
    for a in artifacts:
        by_capture.setdefault(a.source_capture_id or f"idx:{a.step_index}", []).append(a)
    for idx, env in enumerate(envs):
        role = _role(env)
        if role != "attacker":
            continue
        blob = json.dumps({"url": env.get("url"), "body": env.get("body"), "graphql": env.get("graphql"), "response": env.get("response_body") or env.get("response")}, default=str).lower()
        if not (PREP_RE.search(blob) or TERMINAL_RE.search(blob)):
            continue
        cid = str(env.get("source_capture_id") or env.get("capture_id") or env.get("id") or f"idx:{idx}")
        arts = by_capture.get(cid, [])
        controls = [a for a in arts if a.kind == "control"]
        if not controls:
            controls = [a for a in arts if a.role == "attacker"][:3]
        if not controls:
            continue
        name = _capability_name(env, controls)
        caps.append(Capability(
            capability_id="cap_" + hashlib.sha256((cid + name + json.dumps([a.value for a in controls], sort_keys=True)).encode()).hexdigest()[:12],
            name=name,
            role=role,
            artifacts=controls,
            source_capture_id=cid,
            step_index=idx,
            unlocks=_unlocks_from_blob(blob),
            confidence=0.9 if PREP_RE.search(blob) else 0.75,
        ))
    return caps


def _promote_attacker_prep_outputs(envs: list[dict[str, Any]], artifacts: list[ChainArtifact]) -> list[ChainArtifact]:
    by_idx = {i: e for i, e in enumerate(envs)}
    out: list[ChainArtifact] = []
    for a in artifacts:
        env = by_idx.get(a.step_index, {})
        blob = json.dumps({"url": env.get("url"), "body": env.get("body"), "graphql": env.get("graphql"), "response": env.get("response_body") or env.get("response")}, default=str).lower()
        if a.role == "attacker" and PREP_RE.search(blob):
            b = copy.deepcopy(a)
            b.kind = "control"
            b.confidence = max(b.confidence, 0.9)
            out.append(b)
    return out


def _terminal_slots(env: dict[str, Any]) -> list[TerminalSlot]:
    slots: list[TerminalSlot] = []
    url = str(env.get("url") or "")
    try:
        parts = urlsplit(url)
        segs = [s for s in parts.path.split("/") if s]
        for i, seg in enumerate(segs):
            if _looks_id(seg):
                prev = segs[i - 1] if i else "path"
                path = f"url.path.{i}:{prev}"
                slots.append(TerminalSlot(path=path, old_value=seg, hint=_hint(path), slot_type=_slot_type(path, env)))
        for k, v in parse_qsl(parts.query, keep_blank_values=True):
            if _looks_id(v) or ID_KEY_RE.search(k):
                path = f"url.query.{k}"
                slots.append(TerminalSlot(path=path, old_value=str(v), hint=_hint(path), slot_type=_slot_type(path, env)))
    except Exception:
        pass
    for field in ("body", "json", "data", "graphql"):
        slots.extend(_slots_from_obj(env.get(field), field, env))
    # If body contains GraphQL variables, inspect that normalized path too.
    body = env.get("body")
    if isinstance(body, dict) and isinstance(body.get("variables"), (dict, list)):
        slots.extend(_slots_from_obj(body.get("variables"), "body.variables", env))
    return _dedupe_slots(slots)


def _slots_from_obj(obj: Any, prefix: str, env: dict[str, Any]) -> list[TerminalSlot]:
    out: list[TerminalSlot] = []
    def walk(x: Any, path: str = "") -> None:
        if isinstance(x, dict):
            for k, v in x.items():
                p = f"{path}.{k}" if path else str(k)
                if isinstance(v, (str, int)) and (ID_KEY_RE.search(str(k)) or _looks_id(v)):
                    full = f"{prefix}.{p}"
                    out.append(TerminalSlot(path=full, old_value=str(v), hint=_hint(full), slot_type=_slot_type(full, env)))
                walk(v, p)
        elif isinstance(x, list):
            for i, v in enumerate(x):
                walk(v, f"{path}[{i}]")
        elif isinstance(x, (str, int)) and _looks_id(x):
            full = f"{prefix}.{path}"
            out.append(TerminalSlot(path=full, old_value=str(x), hint=_hint(full), slot_type=_slot_type(full, env)))
    walk(obj)
    return out


def _slot_type(path: str, env: dict[str, Any]) -> str:
    p = path.lower()
    if CONTROL_RE.search(p) and not RESOURCE_RE.search(p):
        return "control"
    if RESOURCE_RE.search(p) or OWNER_RE.search(p):
        return "resource"
    # Body-only batch/commit flows often use generic refs.  Use terminal context:
    blob = json.dumps({"url": env.get("url"), "body": env.get("body"), "graphql": env.get("graphql")}, default=str).lower()
    if "challenge" in blob or "proof" in blob or "binding" in blob:
        if any(x in p for x in ("proof", "binding", "challenge", "nonce", "step", "factor")):
            return "control"
    return "resource" if any(x in blob for x in ("victim", "owner", "wallet", "quote", "hold", "case", "policy", "template")) else "unknown"


def _build_slot_assignments(
    terminal: dict[str, Any],
    slots: list[TerminalSlot],
    victim_resources: list[ChainArtifact],
    attacker_controls: list[ChainArtifact],
    attacker_resources: list[ChainArtifact],
) -> list[dict[str, ChainArtifact]]:
    variants: list[dict[str, ChainArtifact]] = []
    # Primary variant: victim resources in resource slots, attacker controls in controls.
    primary: dict[str, ChainArtifact] = {}
    for s in slots:
        if s.slot_type == "control":
            art = _best_artifact_for_slot(s, attacker_controls) or _best_artifact_for_slot(s, attacker_resources)
        else:
            art = _best_artifact_for_slot(s, victim_resources)
            # Generic actor/proof/binding refs should remain attacker-owned even
            # if classified unknown by a bland key name.
            if s.slot_type == "unknown" and any(x in s.path.lower() for x in ("actor", "proof", "binding", "challenge", "nonce", "step")):
                art = _best_artifact_for_slot(s, attacker_controls) or art
        if art:
            primary[s.path] = art
    if primary:
        variants.append(primary)

    # Alternate: one victim resource + all attacker controls; useful when generic
    # body-only refs need a single foreign pivot.
    for resource in _rank_artifacts_for_terminal(terminal, victim_resources)[:5]:
        alt: dict[str, ChainArtifact] = {}
        for s in slots:
            if s.slot_type == "control":
                c = _best_artifact_for_slot(s, attacker_controls)
                if c: alt[s.path] = c
            elif not alt or s.slot_type == "resource":
                alt[s.path] = _best_artifact_for_slot(s, [resource]) or resource
        if alt:
            variants.append(alt)

    # Alternate: victim policy/template plus attacker-owned actor resource.
    for s in slots:
        if s.slot_type == "resource" and any(x in s.path.lower() for x in ("policy", "template", "scope", "rule")):
            v = _best_artifact_for_slot(s, victim_resources)
            if not v:
                continue
            alt = {s.path: v}
            for cslot in slots:
                if cslot.path == s.path:
                    continue
                c = _best_artifact_for_slot(cslot, attacker_controls if cslot.slot_type == "control" else attacker_resources)
                if c:
                    alt[cslot.path] = c
            variants.append(alt)
    return _dedupe_assignments(variants)


def _best_artifact_for_slot(slot: TerminalSlot, artifacts: list[ChainArtifact]) -> ChainArtifact | None:
    if not artifacts:
        return None
    scored = []
    for a in artifacts:
        score = a.confidence * 100
        if slot.hint and slot.hint == a.hint:
            score += 80
        elif slot.hint and slot.hint in a.path.lower():
            score += 45
        if slot.slot_type == a.kind:
            score += 35
        if slot.old_value == a.value:
            score -= 20  # mutation should change something when possible
        # Opaque values with matching length/shape are good substitutes.
        if _shape(slot.old_value) == _shape(a.value):
            score += 18
        scored.append((score, a))
    scored.sort(key=lambda x: x[0], reverse=True)
    return scored[0][1]


def _rank_artifacts_for_terminal(terminal: dict[str, Any], artifacts: list[ChainArtifact]) -> list[ChainArtifact]:
    blob = json.dumps(terminal, default=str).lower()
    scored = []
    for a in artifacts:
        score = a.confidence * 100
        if a.hint and a.hint in blob:
            score += 50
        if a.role == "victim":
            score += 20
        scored.append((score, a))
    scored.sort(key=lambda x: x[0], reverse=True)
    return [a for _, a in scored]


def _materialize_assignment(terminal: dict[str, Any], assignment: dict[str, ChainArtifact]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    env = copy.deepcopy(terminal)
    mutations: list[dict[str, Any]] = []
    env["url"], muts = _replace_url_slots(str(env.get("url") or ""), assignment)
    mutations.extend(muts)
    for field in ("body", "json", "data", "graphql"):
        if env.get(field) not in (None, "", {}, []):
            env[field], muts = _replace_obj_slots(env[field], field, assignment)
            mutations.extend(muts)
    if isinstance(env.get("body"), dict) and isinstance(env.get("graphql"), dict) and "variables" in env["body"]:
        env["body"] = copy.deepcopy(env["body"])
        env["body"]["variables"] = copy.deepcopy(env["graphql"].get("variables", env["body"].get("variables")))
    return env, mutations


def _replace_url_slots(url: str, assignment: dict[str, ChainArtifact]) -> tuple[str, list[dict[str, Any]]]:
    if not url:
        return url, []
    parts = urlsplit(url)
    raw_segs = parts.path.split("/")
    segs = [s for s in raw_segs if s]
    # Map compact segment index to raw segment index.
    compact_to_raw = []
    j = 0
    for i, s in enumerate(raw_segs):
        if s:
            compact_to_raw.append(i); j += 1
    muts = []
    for path, art in assignment.items():
        if path.startswith("url.path."):
            m = re.search(r"url\.path\.(\d+)", path)
            if not m:
                continue
            ci = int(m.group(1))
            if 0 <= ci < len(compact_to_raw):
                ri = compact_to_raw[ci]
                old = raw_segs[ri]
                if old != art.value:
                    raw_segs[ri] = art.value
                    muts.append({"location": path, "from": old, "to": art.value, "role": art.role, "kind": art.kind, "why": "goal-chain slot assignment materialized into URL"})
    query = []
    for k, v in parse_qsl(parts.query, keep_blank_values=True):
        art = assignment.get(f"url.query.{k}")
        if art:
            query.append((k, art.value))
            if v != art.value:
                muts.append({"location": f"url.query.{k}", "from": v, "to": art.value, "role": art.role, "kind": art.kind, "why": "goal-chain query slot assignment"})
        else:
            query.append((k, v))
    return urlunsplit((parts.scheme, parts.netloc, "/".join(raw_segs), urlencode(query, doseq=True), parts.fragment)), muts


def _replace_obj_slots(obj: Any, prefix: str, assignment: dict[str, ChainArtifact]) -> tuple[Any, list[dict[str, Any]]]:
    muts: list[dict[str, Any]] = []
    def walk(x: Any, path: str = "") -> Any:
        full = f"{prefix}.{path}".strip(".")
        art = assignment.get(full)
        if art and not isinstance(x, (dict, list)):
            old = str(x)
            if old != art.value:
                muts.append({"location": full, "from": old, "to": art.value, "role": art.role, "kind": art.kind, "why": "goal-chain nested slot assignment"})
            return _cast_like(x, art.value)
        # Some callers expose both graphql.variables.* and body.variables.* paths.
        if full.startswith("body.variables."):
            art = assignment.get("graphql.variables." + full[len("body.variables."):])
            if art and not isinstance(x, (dict, list)):
                old = str(x)
                if old != art.value:
                    muts.append({"location": full, "from": old, "to": art.value, "role": art.role, "kind": art.kind, "why": "goal-chain GraphQL/body variable assignment"})
                return _cast_like(x, art.value)
        if isinstance(x, dict):
            return {k: walk(v, f"{path}.{k}" if path else str(k)) for k, v in x.items()}
        if isinstance(x, list):
            return [walk(v, f"{path}[{i}]") for i, v in enumerate(x)]
        return x
    return walk(copy.deepcopy(obj)), muts


def _chain_steps_for(artifacts: list[ChainArtifact], envs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    source_ids = {a.source_capture_id for a in artifacts if a.source_capture_id}
    steps = []
    for i, e in enumerate(envs):
        cid = str(e.get("source_capture_id") or e.get("capture_id") or e.get("id") or "")
        if cid and cid in source_ids:
            steps.append({"index": i, "role": _role(e), "method": str(e.get("method") or "GET").upper(), "url": e.get("url"), "capture_id": cid, "purpose": "victim_resource" if any(a.source_capture_id == cid and a.role == "victim" for a in artifacts) else "attacker_capability"})
    steps.sort(key=lambda x: x["index"])
    return steps


def _capabilities_for(artifacts: list[ChainArtifact], capabilities: list[Capability]) -> list[Capability]:
    vals = {a.value for a in artifacts}
    out = []
    for c in capabilities:
        if any(a.value in vals for a in c.artifacts):
            out.append(c)
    return out


def _role(env: dict[str, Any]) -> str:
    r = str(env.get("role") or env.get("actor") or "unknown").lower()
    if "victim" in r:
        return "victim"
    if "attacker" in r:
        return "attacker"
    return r


def _is_terminal(env: dict[str, Any]) -> bool:
    blob = json.dumps({"url": env.get("url"), "body": env.get("body"), "graphql": env.get("graphql"), "method": env.get("method")}, default=str).lower()
    method = str(env.get("method") or "GET").upper()
    return method in {"POST", "PUT", "PATCH", "DELETE"} and bool(TERMINAL_RE.search(blob))


def _goal_name(env: dict[str, Any]) -> str:
    blob = (str(env.get("url") or "") + " " + json.dumps(env.get("body") or env.get("graphql") or {}, default=str)).lower()
    for name in ("withdraw", "transfer", "release", "approve", "commit", "finalize", "attach", "grant", "kyc", "policy", "api_key", "settle", "complete"):
        if name in blob:
            return name
    return "terminal_business_action"


def _terminal_score(env: dict[str, Any]) -> int:
    blob = json.dumps(env, default=str).lower()
    score = sum(20 for x in ("withdraw", "transfer", "release", "approve", "commit", "finalize", "policy", "api", "kyc", "graphql", "settle") if x in blob)
    score += 10 if str(env.get("method") or "").upper() in {"POST", "PUT", "PATCH", "DELETE"} else 0
    return score


def _capability_name(env: dict[str, Any], artifacts: list[ChainArtifact]) -> str:
    blob = json.dumps({"url": env.get("url"), "body": env.get("body"), "graphql": env.get("graphql")}, default=str).lower()
    for tok in ("challenge", "beneficiary", "destination", "binding", "proof", "quote", "hold", "intent", "policy", "batch", "device", "factor"):
        if tok in blob:
            return f"can_produce_{tok}"
    h = artifacts[0].hint if artifacts else "artifact"
    return f"can_produce_{h or 'artifact'}"


def _unlocks_from_blob(blob: str) -> list[str]:
    out = []
    for tok in ("finalize", "commit", "release", "approve", "withdraw", "transfer", "attach", "grant", "settle"):
        if tok in blob:
            out.append(tok)
    if not out:
        out = ["terminal_business_action"]
    return out


def _merge_object_ids(existing: Any, artifacts: list[ChainArtifact]) -> list[dict[str, Any]]:
    out = []
    if isinstance(existing, list):
        for item in existing:
            if isinstance(item, dict):
                out.append(dict(item))
            elif item not in (None, ""):
                out.append({"path": "existing", "value": str(item), "source": "existing"})
    for a in artifacts:
        out.append({"path": a.path, "value": a.value, "source": "goal_directed_chain", "role": a.role, "kind": a.kind})
    seen = set(); dedup = []
    for item in out:
        key = (item.get("path"), item.get("value"), item.get("role"))
        if key in seen:
            continue
        seen.add(key); dedup.append(item)
    return dedup


def _looks_id(value: Any) -> bool:
    s = str(value or "")
    if len(s) < 3:
        return False
    if looks_like_business_id(s) or looks_like_opaque_id(s):
        return True
    if re.fullmatch(r"[A-Z0-9]{10,48}", s):
        return True
    if re.fullmatch(r"[0-9a-fA-F]{10,64}", s):
        return True
    if re.search(r"\d", s) and (re.search(r"[_-]", s) or len(s) >= 8):
        return True
    return False


def _contains(env: dict[str, Any], value: str) -> bool:
    return value in json.dumps({"url": env.get("url"), "body": env.get("body"), "json": env.get("json"), "data": env.get("data"), "graphql": env.get("graphql")}, default=str, sort_keys=True)


def _hint(path: str) -> str:
    p = path.lower()
    # Long/specific first.
    for tok in ("beneficiary", "destination", "challenge", "binding", "actor", "proof", "template", "policy", "permission", "resource", "approval", "wallet", "quote", "hold", "order", "case", "intent", "scope", "nonce", "device", "factor", "batch", "step", "node", "key", "user", "account", "flow", "rule"):
        if tok in p:
            return tok
    return ""


def _shape(value: str) -> str:
    s = str(value or "")
    if re.fullmatch(r"[0-9a-fA-F-]{32,36}", s):
        return "uuid"
    if re.fullmatch(r"[A-Z0-9]{20,32}", s):
        return "ulid"
    if re.fullmatch(r"[0-9a-fA-F]{12,64}", s):
        return "hex"
    if "_" in s:
        return "prefixed"
    if "-" in s:
        return "dashed"
    return f"len:{len(s)}"


def _dedupe_artifacts(items: list[ChainArtifact]) -> list[ChainArtifact]:
    seen = set(); out = []
    for a in items:
        key = (a.role, a.kind, a.path, a.value)
        if key in seen or not a.value:
            continue
        seen.add(key); out.append(a)
    return out


def _dedupe_slots(items: list[TerminalSlot]) -> list[TerminalSlot]:
    seen = set(); out = []
    for s in items:
        key = (s.path, s.old_value)
        if key in seen:
            continue
        seen.add(key); out.append(s)
    return out


def _dedupe_assignments(items: list[dict[str, ChainArtifact]]) -> list[dict[str, ChainArtifact]]:
    seen = set(); out = []
    for m in items:
        key = tuple(sorted((k, v.role, v.value) for k, v in m.items()))
        if key in seen:
            continue
        seen.add(key); out.append(m)
    return out


def _pid(terminal: dict[str, Any], assignment: dict[str, ChainArtifact], mutations: list[dict[str, Any]]) -> str:
    blob = json.dumps({"url": terminal.get("url"), "a": {k: asdict(v) for k, v in assignment.items()}, "m": mutations}, sort_keys=True, default=str)
    return "goal_chain_" + hashlib.sha256(blob.encode()).hexdigest()[:16]


def _cast_like(old: Any, new: str) -> Any:
    if isinstance(old, int):
        try:
            return int(new)
        except Exception:
            return new
    return new
