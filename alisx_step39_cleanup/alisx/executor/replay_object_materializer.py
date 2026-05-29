from __future__ import annotations

"""Materialize replay hypotheses into real HTTP/GraphQL requests.

A replay hypothesis is valid only when the intended mutation is present in the
request that will be sent on the wire.  This module therefore produces concrete
attack recipes, not metadata-only claims.  It supports both classic all-foreign
ID substitution and mixed business-logic mutations such as:

* victim path object + attacker-owned body controls
* attacker path object + victim template/scope/body object
* victim quote/wallet + attacker beneficiary/challenge/destination

The mixed strategies are intentionally explicit because many business-logic
bugs are confused-deputy flaws where replacing every identifier with the
victim's values destroys the exploit instead of testing it.
"""

import copy
import json
import re
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import math

STATIC_SEGMENTS = {"api", "v1", "v2", "v3", "me", "self", "status", "health", "login", "logout"}
OBJECT_WORDS = {"wallet", "quote", "account", "user", "profile", "case", "intent", "approval", "flow", "order", "invoice", "transaction", "key", "node", "resource", "subject", "owner"}
ROLE_WORDS = {"attacker", "victim", "admin", "owner", "user"}

def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq = {ch: s.count(ch) for ch in set(s)}
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in freq.values())

def looks_like_opaque_id(value: Any) -> bool:
    s = str(value or "").strip()
    if len(s) < 10 or len(s) > 160:
        return False
    low = s.lower()
    if low in STATIC_SEGMENTS or low in {"authorization", "bearer", "undefined", "null", "true", "false"}:
        return False
    if "/" in s or " " in s:
        return False
    if re.fullmatch(r"[0-9a-f]{24}", low):
        return True
    if re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", low):
        return True
    if re.fullmatch(r"[0-9A-HJKMNP-TV-Z]{20,32}", s):
        return True
    if re.fullmatch(r"[A-Za-z0-9_-]{14,80}", s):
        has_alpha = bool(re.search(r"[A-Za-z]", s))
        has_digit = bool(re.search(r"\d", s))
        if has_alpha and has_digit and _shannon_entropy(s) >= 3.0:
            return True
    return False

def looks_like_business_id(value: Any, *, key_hint: str = "") -> bool:
    s = str(value or "").strip()
    kh = str(key_hint or "").lower()
    if len(s) < 3 and not (kh in OBJECT_WORDS or ID_KEY_RE.search(kh)):
        return False
    low = s.lower()
    if low in STATIC_SEGMENTS:
        return False
    if ID_KEY_RE.search(kh) and len(s) >= 1:
        return True
    if kh in OBJECT_WORDS and len(s) >= 1 and re.fullmatch(r"[A-Za-z0-9_-]+", s):
        return True
    if re.fullmatch(r"\d{3,}", s):
        return True
    if re.fullmatch(r"[0-9a-f]{8,}(-[0-9a-f]{4,})*", low):
        return True
    if any(w in low for w in ROLE_WORDS) and ("_" in low or "-" in low):
        return True
    if any(w in low for w in OBJECT_WORDS) and (re.search(r"\d", low) or "_" in low or "-" in low):
        return True
    if re.search(r"(?i)^(w_|q_|key_|tmpl_|tpl_|ben_|chal_|acct_|usr_|wallet_|quote_|api_key_|ak_|kyc_|wd_|tx_|case_|intent_|appr_|flow_)", s):
        return True
    return looks_like_opaque_id(s)


ID_KEY_RE = re.compile(r"(^id$|_id$|Id$|Ref$|ref$|uuid|object|wallet|api[_-]?key|key_id|from_wallet_id|wallet_id|account_id|user_id|owner_id|quote_id|template_id|scope_template_id|beneficiary_id|challenge_id|destination_id|case_id|intent_id|approval_id|flow_id|request_id|operation_id|node_id|nodeId|binding_id|bindingId|resource_id|resourceId|subject_id|subjectId|owner_ref|ownerRef|actor_id|actorId|proof_id|proofId|holdRef|orderRef|stepRef|deviceRef|keyRef|policyRef|templateRef|bindingRef|actorProof)", re.I)
OWN_CONTROL_RE = re.compile(r"(beneficiary|challenge|destination|otp|mfa|totp|address|recipient|binding|actor|proof|nonce|verifier|auth|signature|signed|device|step|client)", re.I)
FOREIGN_BODY_RE = re.compile(r"(template|scope|policy|permission|role|wallet|from_wallet|account|user|quote|api[_-]?key|key_id|node|case|resource|subject|owner|intent|approval|flow)", re.I)
PATH_FOREIGN_RE = re.compile(r"(quote|wallet|withdraw|transaction|account|user|kyc|case|intent|approval|flow|order|invoice|api-keys|api_key)", re.I)
GRAPHQL_FOREIGN_RE = re.compile(r"(node|case|resource|subject|object|wallet|account|user|owner|template|scope|policy|permission|role|intent|approval|flow|key)", re.I)
GRAPHQL_BINDING_CONTROL_RE = re.compile(r"(binding|actor|proof|challenge|nonce|verifier|signature|device|session|csrf|otp|mfa)", re.I)

PATH_OWN_CONTROL_RE = re.compile(r"(binding|actor|proof|challenge|nonce|verifier|signature|device|session|csrf|otp|mfa|step|client|beneficiary|destination|recipient)", re.I)
PATH_FOREIGN_RESOURCE_RE = re.compile(r"(case|node|resource|subject|object|wallet|quote|intent|approval|flow|hold|order|policy|template|scope|permission|role)", re.I)
PATH_FOREIGN_CASE_RE = re.compile(r"(case|node|resource|subject|approval|flow)", re.I)
PATH_FOREIGN_POLICY_RULE_RE = re.compile(r"(rules|policy|template|scope|permission|role)", re.I)
PATH_FOREIGN_HOLD_RE = re.compile(r"(hold|order)", re.I)


def materialize_foreign_object(attacker_envelope: dict[str, Any], victim_envelope: dict[str, Any] | None = None, victim_response: Any = None) -> dict[str, Any]:
    """Return the best concrete replay envelope for legacy callers.

    Prefer mixed recipes over naive all-foreign when endpoint semantics indicate
    business-logic checks.  The returned envelope is always executable only if a
    victim object was inserted into URL/body/graphql wire data.
    """
    recipes = materialize_attack_recipes(attacker_envelope, victim_envelope, victim_response)
    if recipes:
        return recipes[0]
    env = copy.deepcopy(attacker_envelope or {})
    env["role"] = "attacker"
    env["replay_materialization"] = {
        "status": "failed",
        "strategy": "none",
        "mutation_count": 0,
        "mutations": [],
        "wire_contains_victim_object": False,
        "reason": "no concrete victim object could be inserted into URL/body/graphql",
    }
    env["materialized_foreign_object"] = False
    env["executable"] = False
    env["repair_reason"] = "foreign_object_materialization_failed"
    return env


def materialize_attack_recipes(attacker_envelope: dict[str, Any], victim_envelope: dict[str, Any] | None = None, victim_response: Any = None, *, max_recipes: int = 8) -> list[dict[str, Any]]:
    """Build multiple concrete attack recipes from existing project signals.

    This is the glue layer between workflow/business reasoning and replay: it
    creates a matrix of executable request mutations instead of a single simple
    substitution.  Every recipe contains ``replay_materialization`` and is safe
    to hand to the executor only when ``materialized_foreign_object`` is true.
    """
    attacker = _with_graphql_view(copy.deepcopy(attacker_envelope or {}))
    victim = _with_graphql_view(copy.deepcopy(victim_envelope or {}))
    attacker_ids = _collect_object_ids(attacker)
    victim_ids = _collect_object_ids(victim)
    if victim_response not in (None, "", {}, []):
        victim_ids.extend(_extract_ids_from_obj(victim_response, prefix="victim_response"))
    attacker_ids = _dedupe_ids(attacker_ids)
    victim_ids = _dedupe_ids(victim_ids)
    replacements = _pair_replacements(attacker_ids, victim_ids)
    if not replacements:
        same = _same_cross_role_ids(attacker_ids, victim_ids)
        if same:
            env = copy.deepcopy(attacker)
            env["role"] = "attacker"
            env["object_ids"] = _dedupe_ids(same)
            env["expected_behavior"] = {
                "check": "cross_role_authorization",
                "expected_status": [403, 404],
                "deny_expected": True,
                "explain": "attacker session probes object also observed in victim context; ownership proof must decide whether it is foreign/public/shared",
            }
            env["attack_recipe"] = {
                "strategy": "same_object_cross_role_probe",
                "family": "authorization_boundary",
                "description": "same concrete object appeared in attacker/victim route pair; execute attacker wire request and require ownership/refutation controls",
                "kept_attacker_owned_fields": [],
                "foreign_fields": [x.get("path") for x in same],
                "source_modules": ["route_inference", "workflow", "business_logic_director", "object_materializer"],
            }
            env["replay_materialization"] = {
                "status": "applied",
                "strategy": "same_object_cross_role_probe",
                "mutation_count": 0,
                "mutations": [],
                "attacker_object_values": sorted({str(x.get("value")) for x in attacker_ids if x.get("value") is not None}),
                "victim_object_values": sorted({str(x.get("value")) for x in victim_ids if x.get("value") is not None}),
                "wire_contains_victim_object": True,
                "reason": "same concrete object is present in both role envelopes; no metadata-only mutation required, proof/refutation must validate owner and access boundary",
            }
            env["materialized_foreign_object"] = True
            return [env]
        return []

    specs = _strategy_specs(attacker, victim, attacker_ids, victim_ids, replacements)
    recipes: list[dict[str, Any]] = []
    seen_wire: set[str] = set()
    for spec in specs:
        env, mutations = _apply_strategy(attacker, replacements, spec)
        if not mutations:
            continue
        applied_values = [str(m.get("to")) for m in mutations if m.get("to") is not None]
        wire_ok = _wire_contains_any(env, applied_values)
        env["role"] = "attacker"
        env["object_ids"] = _dedupe_ids(_ids_for_strategy(attacker_ids, victim_ids, spec, mutations))
        env["expected_behavior"] = {
            "check": "cross_role_authorization",
            "expected_status": [403, 404],
            "deny_expected": True,
            "explain": f"attacker session executes materialized {spec['strategy']} recipe with victim-owned object data",
        }
        env["attack_recipe"] = {
            "strategy": spec["strategy"],
            "family": spec.get("family", "authorization_boundary"),
            "description": spec.get("description", "concrete cross-role materialization"),
            "kept_attacker_owned_fields": spec.get("keep_body_keys", []),
            "foreign_fields": spec.get("foreign_body_keys", []) + spec.get("foreign_url", []),
            "source_modules": ["workflow", "business_logic_director", "mutation_engine", "object_materializer"],
        }
        env["replay_materialization"] = {
            "status": "applied" if wire_ok else "failed",
            "strategy": spec["strategy"],
            "mutation_count": len(mutations),
            "mutations": mutations,
            "attacker_object_values": sorted({str(x.get("value")) for x in attacker_ids if x.get("value") is not None}),
            "victim_object_values": sorted({str(x.get("value")) for x in victim_ids if x.get("value") is not None}),
            "wire_contains_victim_object": wire_ok,
            "reason": f"{spec['strategy']} inserted victim data into concrete wire request" if wire_ok else f"{spec['strategy']} did not alter wire request",
        }
        env["materialized_foreign_object"] = bool(wire_ok)
        if not wire_ok:
            env["executable"] = False
            env["repair_reason"] = "foreign_object_materialization_failed"
            continue
        sig = _wire_signature(env)
        # Keep backwards-compatible named recipes even when a newer path-aware
        # recipe creates the same wire request.  The executor can dedupe later,
        # but tests and downstream modules may depend on the semantic strategy
        # name to route proof/learning feedback.
        if sig in seen_wire and spec.get("strategy") not in {"graphql_foreign_node_own_binding", "graphql_foreign_policy_own_actor"}:
            continue
        seen_wire.add(sig)
        recipes.append(env)
        if len(recipes) >= max_recipes:
            break
    return recipes


def require_materialized_foreign_object(envelope: dict[str, Any]) -> str:
    mat = (envelope or {}).get("replay_materialization") or {}
    if not mat:
        return "missing_replay_materialization"
    if mat.get("status") != "applied" or not mat.get("wire_contains_victim_object"):
        return mat.get("reason") or "foreign_object_not_materialized_into_wire_request"
    return ""


def _strategy_specs(attacker: dict[str, Any], victim: dict[str, Any], attacker_ids: list[dict[str, Any]], victim_ids: list[dict[str, Any]], replacements: list[tuple[str, str, str]]) -> list[dict[str, Any]]:
    blob = json.dumps({"url": attacker.get("url"), "body": attacker.get("body"), "graphql": attacker.get("graphql")}, default=str).lower()
    specs: list[dict[str, Any]] = []

    # Deep, path-aware business recipes must run before generic swaps.  The old
    # implementation looked only at the final key (often just "ref"), so nested
    # GraphQL/body-only flows lost the business context.  These modes inspect the
    # full variable path and keep attacker-owned proof/binding/step controls.
    if _looks_graphql(attacker):
        if any(x in blob for x in ("case", "node", "approval", "binding", "actorproof", "stepref")):
            specs.append({
                "strategy": "graphql_path_foreign_case_own_controls",
                "family": "graphql_nested_binding_confusion",
                "description": "victim GraphQL case/node/resource plus attacker-owned binding/proof/client step",
                "url_mode": "own", "body_mode": "path_foreign_case_own_controls", "graphql_mode": "path_foreign_case_own_controls",
                "keep_body_keys": ["bindingRef", "actorProof", "stepRef", "deviceRef"],
                "foreign_body_keys": ["case.node.ref", "resource.ref", "subject.ref"],
            })
        if any(x in blob for x in ("rules", "policy", "template", "scope", "permission")):
            specs.append({
                "strategy": "graphql_path_foreign_rules_own_subject_actor",
                "family": "graphql_array_policy_laundering",
                "description": "attacker subject/key/actor with victim policy/template refs in GraphQL arrays",
                "url_mode": "own", "body_mode": "path_foreign_policy_own_actor", "graphql_mode": "path_foreign_policy_own_actor",
                "keep_body_keys": ["keyRef", "actor", "deviceRef", "subject"],
                "foreign_body_keys": ["rules[].ref", "policyRef", "templateRef"],
            })

    # Body-only confused-deputy flows: same route for both roles, foreign object
    # lives only in the JSON body while proof/challenge/step stays attacker-owned.
    if any(x in blob for x in ("release-hold", "holdref", "orderref", "stepref", "hold", "order")):
        specs.append({
            "strategy": "body_only_foreign_hold_order_own_step",
            "family": "body_only_state_confused_deputy",
            "description": "victim hold/order refs with attacker-owned step/proof controls on same endpoint",
            "url_mode": "own", "body_mode": "path_foreign_hold_own_step", "graphql_mode": "path_foreign_hold_own_step",
            "keep_body_keys": ["stepRef", "actorProof", "deviceRef"],
            "foreign_body_keys": ["holdRef", "orderRef"],
        })

    # Business-logic mixed recipes first.  They catch confused-deputy cases where
    # the victim object must be combined with attacker-owned controls.
    if any(x in blob for x in ("withdraw", "quote", "beneficiary", "challenge", "wallet")):
        specs.append({
            "strategy": "foreign_path_own_body_controls",
            "family": "money_boundary_confused_deputy",
            "description": "victim path/quote/wallet with attacker-owned beneficiary/challenge/destination controls",
            "url_mode": "foreign", "body_mode": "own_controls", "graphql_mode": "own_controls",
            "keep_body_keys": ["beneficiary_id", "challenge_id", "destination_id", "address_id"],
            "foreign_url": ["quote_id", "wallet_id", "transaction_id"],
        })
        specs.append({
            "strategy": "foreign_body_wallet_own_controls",
            "family": "money_boundary_body_confusion",
            "description": "victim wallet/quote in body while retaining attacker-owned payout controls",
            "url_mode": "own", "body_mode": "foreign_except_controls", "graphql_mode": "foreign_except_controls",
            "keep_body_keys": ["beneficiary_id", "challenge_id", "destination_id", "address_id"],
            "foreign_body_keys": ["from_wallet_id", "wallet_id", "quote_id"],
        })
    if _looks_graphql(attacker) and any(x in blob for x in ("node", "binding", "case", "approval", "intent", "resource", "actor", "proof", "template", "scope", "policy")):
        specs.append({
            "strategy": "graphql_foreign_node_own_binding",
            "family": "graphql_nested_binding_confusion",
            "description": "victim GraphQL node/case/resource with attacker-owned binding/actor/proof controls",
            "url_mode": "own", "body_mode": "own", "graphql_mode": "foreign_node_own_binding",
            "keep_body_keys": ["bindingId", "binding_id", "actorProof", "actor_proof", "actorId", "actor_id", "challengeId", "challenge_id", "nonce"],
            "foreign_body_keys": ["nodeId", "node_id", "caseId", "case_id", "resourceId", "resource_id", "subjectId", "subject_id", "templateId", "template_id"],
        })
        specs.append({
            "strategy": "graphql_foreign_policy_own_actor",
            "family": "graphql_capability_escalation",
            "description": "victim GraphQL template/scope/policy with attacker-owned actor/resource controls",
            "url_mode": "own", "body_mode": "own", "graphql_mode": "foreign_policy_own_actor",
            "keep_body_keys": ["actorId", "actor_id", "keyId", "key_id", "bindingId", "binding_id", "proof", "actorProof"],
            "foreign_body_keys": ["templateId", "template_id", "scopeTemplateId", "scope_template_id", "policyId", "policy_id", "roleId", "role_id"],
        })
    if any(x in blob for x in ("api-key", "api_key", "template", "scope", "policy", "permission", "role")):
        specs.append({
            "strategy": "own_resource_foreign_policy_template",
            "family": "capability_escalation_template_confusion",
            "description": "attacker-owned key/resource with victim-owned template/scope/policy body object",
            "url_mode": "own", "body_mode": "foreign_policy", "graphql_mode": "foreign_policy",
            "keep_url_keys": ["api_key_id", "key_id"],
            "foreign_body_keys": ["scope_template_id", "template_id", "policy_id", "role_id", "permission_id"],
        })
    # Generic recipes after specific ones.
    specs.extend([
        {"strategy": "foreign_path_own_body", "family": "mixed_authorization", "description": "foreign URL/path/query object with original attacker body", "url_mode": "foreign", "body_mode": "own", "graphql_mode": "own"},
        {"strategy": "own_path_foreign_body", "family": "mixed_authorization", "description": "original attacker URL/path/query with foreign body/graphql object", "url_mode": "own", "body_mode": "foreign", "graphql_mode": "foreign"},
        {"strategy": "all_foreign", "family": "classic_idor", "description": "replace matching URL/body/graphql objects with victim-owned values", "url_mode": "foreign", "body_mode": "foreign", "graphql_mode": "foreign"},
    ])
    return specs


def _apply_strategy(attacker: dict[str, Any], replacements: list[tuple[str, str, str]], spec: dict[str, Any]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    env = copy.deepcopy(attacker or {})
    mutations: list[dict[str, Any]] = []
    if spec.get("url_mode") == "foreign":
        env["url"], url_mutations = _replace_url(str(env.get("url") or ""), replacements)
        mutations.extend(url_mutations)
    for field in ("body", "json", "data"):
        if field in env and env.get(field) not in (None, "", {}, []):
            mode = spec.get("body_mode", "foreign")
            if mode == "foreign":
                env[field], body_mutations = _replace_obj(env.get(field), replacements, prefix=field)
            elif mode == "foreign_except_controls":
                env[field], body_mutations = _replace_obj(env.get(field), replacements, prefix=field, key_filter=lambda k: not OWN_CONTROL_RE.search(str(k)))
            elif mode == "foreign_policy":
                env[field], body_mutations = _replace_obj(env.get(field), replacements, prefix=field, key_filter=lambda k: bool(FOREIGN_BODY_RE.search(str(k))))
            elif mode == "foreign_node_own_binding":
                # Path-aware: keys are often generic (ref/id), full path tells us
                # whether this is a node/case/resource or an attacker-owned binding/proof.
                env[field], body_mutations = _replace_obj_path(env.get(field), replacements, prefix=field, path_filter=_path_foreign_case_own_controls)
            elif mode == "foreign_policy_own_actor":
                env[field], body_mutations = _replace_obj_path(env.get(field), replacements, prefix=field, path_filter=_path_foreign_policy_own_actor)
            elif mode == "path_foreign_case_own_controls":
                env[field], body_mutations = _replace_obj_path(env.get(field), replacements, prefix=field, path_filter=_path_foreign_case_own_controls)
            elif mode == "path_foreign_policy_own_actor":
                env[field], body_mutations = _replace_obj_path(env.get(field), replacements, prefix=field, path_filter=_path_foreign_policy_own_actor)
            elif mode == "path_foreign_hold_own_step":
                env[field], body_mutations = _replace_obj_path(env.get(field), replacements, prefix=field, path_filter=_path_foreign_hold_own_step)
            else:
                body_mutations = []
            mutations.extend(body_mutations)
    if isinstance(env.get("graphql"), dict):
        mode = spec.get("graphql_mode", spec.get("body_mode", "foreign"))
        if mode == "foreign":
            env["graphql"], gql_mutations = _replace_obj(env.get("graphql"), replacements, prefix="graphql")
        elif mode == "foreign_except_controls":
            env["graphql"], gql_mutations = _replace_obj(env.get("graphql"), replacements, prefix="graphql", key_filter=lambda k: not OWN_CONTROL_RE.search(str(k)))
        elif mode == "foreign_policy":
            env["graphql"], gql_mutations = _replace_obj(env.get("graphql"), replacements, prefix="graphql", key_filter=lambda k: bool(FOREIGN_BODY_RE.search(str(k))))
        elif mode == "foreign_node_own_binding":
            env["graphql"], gql_mutations = _replace_obj_path(env.get("graphql"), replacements, prefix="graphql", path_filter=_path_foreign_case_own_controls)
        elif mode == "foreign_policy_own_actor":
            env["graphql"], gql_mutations = _replace_obj_path(env.get("graphql"), replacements, prefix="graphql", path_filter=_path_foreign_policy_own_actor)
        elif mode == "path_foreign_case_own_controls":
            env["graphql"], gql_mutations = _replace_obj_path(env.get("graphql"), replacements, prefix="graphql", path_filter=_path_foreign_case_own_controls)
        elif mode == "path_foreign_policy_own_actor":
            env["graphql"], gql_mutations = _replace_obj_path(env.get("graphql"), replacements, prefix="graphql", path_filter=_path_foreign_policy_own_actor)
        elif mode == "path_foreign_hold_own_step":
            env["graphql"], gql_mutations = _replace_obj_path(env.get("graphql"), replacements, prefix="graphql", path_filter=_path_foreign_hold_own_step)
        else:
            gql_mutations = []
        mutations.extend(gql_mutations)
        if isinstance(env.get("body"), dict) and isinstance(env["body"].get("variables"), (dict, list)):
            env["body"] = copy.deepcopy(env["body"])
            env["body"]["variables"] = copy.deepcopy(env["graphql"].get("variables", env["body"].get("variables")))
    return env, mutations


def _with_graphql_view(env: dict[str, Any]) -> dict[str, Any]:
    """Expose GraphQL body as env['graphql'] so nested mutation strategies are not bypassed.

    Older pipeline paths store GraphQL only as the raw HTTP body.  The materializer
    must not require a separate pre-populated graphql field; otherwise nested
    GraphQL bugs become invisible even though capture preserved the envelope.
    """
    if not isinstance(env, dict):
        return {}
    body = env.get("body")
    if not env.get("graphql") and isinstance(body, dict) and ("variables" in body or "operationName" in body or "query" in body or "extensions" in body):
        env["graphql"] = copy.deepcopy(body)
    return env


def _looks_graphql(env: dict[str, Any]) -> bool:
    body = env.get("body") if isinstance(env, dict) else None
    return bool(isinstance(env.get("graphql"), dict) or (isinstance(body, dict) and ("variables" in body or "operationName" in body or "query" in body)))


def _graphql_node_key(key: Any) -> bool:
    k = str(key or "")
    if GRAPHQL_BINDING_CONTROL_RE.search(k):
        return False
    return bool(re.search(r"(node|case|resource|subject|object|owner|intent|approval|flow|wallet|account|user)", k, re.I))


def _graphql_policy_key(key: Any) -> bool:
    k = str(key or "")
    if GRAPHQL_BINDING_CONTROL_RE.search(k) or re.search(r"(actor|keyId|key_id)", k, re.I):
        return False
    return bool(re.search(r"(template|scope|policy|permission|role)", k, re.I))


def _collect_object_ids(envelope: dict[str, Any]) -> list[dict[str, Any]]:
    ids: list[dict[str, Any]] = []
    for item in envelope.get("object_ids") or []:
        if isinstance(item, dict) and item.get("value") not in (None, ""):
            ids.append({"path": str(item.get("path") or "object"), "value": str(item.get("value")), "source": "object_ids"})
    ids.extend(_extract_ids_from_url(envelope.get("url") or ""))
    for field in ("body", "json", "data", "graphql"):
        if envelope.get(field) not in (None, "", {}, []):
            ids.extend(_extract_ids_from_obj(envelope.get(field), prefix=field))
    return _dedupe_ids(ids)


def _extract_ids_from_url(url: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    parts = urlsplit(str(url or ""))
    segs = [s for s in parts.path.split("/") if s]
    for i, seg in enumerate(segs):
        if _looks_like_id(seg):
            key = segs[i - 1] if i else "path_id"
            out.append({"path": f"url.path.{i}:{key}", "value": str(seg), "key": key, "source": "url"})
    for key, value in parse_qsl(parts.query, keep_blank_values=True):
        if ID_KEY_RE.search(str(key)) or _looks_like_id(value):
            out.append({"path": f"url.query.{key}", "value": str(value), "key": key, "source": "url"})
    return out


def _extract_ids_from_obj(obj: Any, prefix: str = "") -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    def walk(x: Any, path: str = "") -> None:
        if isinstance(x, dict):
            for k, v in x.items():
                p = f"{path}.{k}" if path else str(k)
                if isinstance(v, (str, int)) and (ID_KEY_RE.search(str(k)) or looks_like_business_id(v, key_hint=str(k)) or looks_like_opaque_id(v)):
                    out.append({"path": f"{prefix}.{p}".strip("."), "value": str(v), "key": str(k), "source": prefix or "object"})
                walk(v, p)
        elif isinstance(x, list):
            for i, v in enumerate(x):
                walk(v, f"{path}[{i}]")
    walk(obj)
    return out



def _same_cross_role_ids(attacker_ids: list[dict[str, Any]], victim_ids: list[dict[str, Any]]) -> list[dict[str, Any]]:
    victim_values = {str(v.get("value")) for v in victim_ids if v.get("value") is not None}
    same = []
    for a in attacker_ids:
        av = str(a.get("value") or "")
        if av and av in victim_values:
            item = dict(a)
            item["source"] = "same_cross_role_observation"
            same.append(item)
    return _dedupe_ids(same)

def _pair_replacements(attacker_ids: list[dict[str, Any]], victim_ids: list[dict[str, Any]]) -> list[tuple[str, str, str]]:
    pairs: list[tuple[str, str, str]] = []
    used_exact: set[tuple[str, str]] = set()
    for a in attacker_ids:
        av = str(a.get("value") or "")
        if not av:
            continue
        for best in _victim_matches(a, victim_ids):
            vv = str(best.get("value") or "")
            if vv and vv != av and (av, vv) not in used_exact:
                used_exact.add((av, vv))
                pairs.append((av, vv, f"{a.get('path')} -> {best.get('path')}"))
                break
    return pairs


def _victim_matches(attacker: dict[str, Any], victims: list[dict[str, Any]]) -> list[dict[str, Any]]:
    apath = _norm_path(attacker.get("path")); akey = str(attacker.get("key") or _last_token(apath))
    candidates = [v for v in victims if str(v.get("value") or "") != str(attacker.get("value") or "")]
    scored = []
    for v in candidates:
        score = 0
        vpath = _norm_path(v.get("path")); vkey = str(v.get("key") or _last_token(vpath))
        if apath and vpath and apath == vpath: score += 100
        if akey and vkey and akey.lower() == vkey.lower(): score += 80
        if _last_token(apath) and _last_token(apath) == _last_token(vpath): score += 50
        if attacker.get("source") == v.get("source"): score += 10
        for token in ("quote", "wallet", "template", "api_key", "key", "beneficiary", "challenge", "account", "user"):
            if token in apath and token in vpath: score += 8
        scored.append((score, v))
    scored.sort(key=lambda x: x[0], reverse=True)
    return [v for _, v in scored]


def _replace_url(url: str, replacements: list[tuple[str, str, str]]) -> tuple[str, list[dict[str, Any]]]:
    if not url: return url, []
    parts = urlsplit(url); path = parts.path; query_pairs = parse_qsl(parts.query, keep_blank_values=True)
    mutations: list[dict[str, Any]] = []
    for old, new, why in replacements:
        new_path = re.sub(rf"(?<=/){re.escape(old)}(?=/|$)", new, path)
        if new_path != path:
            mutations.append({"location": "url.path", "from": old, "to": new, "why": why})
            path = new_path
        changed_pairs = []
        for k, v in query_pairs:
            if v == old:
                changed_pairs.append((k, new)); mutations.append({"location": f"url.query.{k}", "from": old, "to": new, "why": why})
            else:
                changed_pairs.append((k, v))
        query_pairs = changed_pairs
    return urlunsplit((parts.scheme, parts.netloc, path, urlencode(query_pairs, doseq=True), parts.fragment)), mutations


def _replace_obj_path(obj: Any, replacements: list[tuple[str, str, str]], prefix: str = "", path_filter=None) -> tuple[Any, list[dict[str, Any]]]:
    """Path-aware object replacement for deep business logic.

    Many GraphQL/body-only envelopes store business values under generic keys
    like ``ref``.  A key-only filter cannot tell ``case.node.ref`` from
    ``approval.bindingRef``.  This helper uses the full dotted path so the
    materializer can keep attacker-owned controls while mutating only the
    victim-owned business slot.
    """
    mutations: list[dict[str, Any]] = []
    def walk(x: Any, path: str = "") -> Any:
        if isinstance(x, dict):
            return {k: walk(v, f"{path}.{k}" if path else str(k)) for k, v in x.items()}
        if isinstance(x, list):
            return [walk(v, f"{path}[{i}]") for i, v in enumerate(x)]
        value = str(x)
        key = _last_token(path)
        if path_filter is not None and not path_filter(path, key, value):
            return x
        if not (ID_KEY_RE.search(str(key)) or looks_like_business_id(value, key_hint=key) or looks_like_opaque_id(value)):
            return x
        for old, new, why in replacements:
            if value == old:
                mutations.append({"location": f"{prefix}.{path}".strip("."), "from": old, "to": new, "why": why})
                return _cast_like(x, new)
        return x
    return walk(copy.deepcopy(obj)), mutations


def _path_foreign_case_own_controls(path: str, key: str, value: str) -> bool:
    p = str(path or "").lower()
    if PATH_OWN_CONTROL_RE.search(p):
        return False
    return bool(PATH_FOREIGN_CASE_RE.search(p) or (key.lower() in {"ref", "id"} and "case" in p))


def _path_foreign_policy_own_actor(path: str, key: str, value: str) -> bool:
    p = str(path or "").lower()
    # subject/key/actor/device are attacker-owned; rules/policy/template are foreign.
    if re.search(r"(subject|keyref|key_id|keyid|actor|device|binding|proof|step|client)", p, re.I):
        return False
    return bool(PATH_FOREIGN_POLICY_RULE_RE.search(p) or ("rules" in p and key.lower() in {"ref", "id"}))


def _path_foreign_hold_own_step(path: str, key: str, value: str) -> bool:
    p = str(path or "").lower()
    if re.search(r"(step|actor|proof|device|challenge|nonce|binding|client)", p, re.I):
        return False
    return bool(PATH_FOREIGN_HOLD_RE.search(p))


def _replace_obj(obj: Any, replacements: list[tuple[str, str, str]], prefix: str = "", key_filter=None) -> tuple[Any, list[dict[str, Any]]]:
    mutations: list[dict[str, Any]] = []
    def walk(x: Any, path: str = "") -> Any:
        if isinstance(x, dict):
            out = {}
            for k, v in x.items():
                p = f"{path}.{k}" if path else str(k)
                out[k] = walk(v, p)
            return out
        if isinstance(x, list):
            return [walk(v, f"{path}[{i}]") for i, v in enumerate(x)]
        value = str(x)
        key = _last_token(path)
        if key_filter is not None and not key_filter(key):
            return x
        if key and not (ID_KEY_RE.search(str(key)) or looks_like_business_id(value, key_hint=key) or looks_like_opaque_id(value)):
            return x
        for old, new, why in replacements:
            if value == old:
                mutations.append({"location": f"{prefix}.{path}".strip("."), "from": old, "to": new, "why": why})
                return _cast_like(x, new)
        return x
    return walk(copy.deepcopy(obj)), mutations


def _ids_for_strategy(attacker_ids: list[dict[str, Any]], victim_ids: list[dict[str, Any]], spec: dict[str, Any], mutations: list[dict[str, Any]]) -> list[dict[str, Any]]:
    values = {str(m.get("to")) for m in mutations if m.get("to") is not None}
    ids = [x for x in victim_ids if str(x.get("value")) in values]
    ids.extend([{"path": str(m.get("location") or "materialized"), "value": str(m.get("to")), "source": "materialization", "strategy": spec.get("strategy")} for m in mutations])
    return ids or victim_ids or attacker_ids


def _wire_contains_any(env: dict[str, Any], values: list[str]) -> bool:
    wire = json.dumps({"url": env.get("url"), "body": env.get("body"), "json": env.get("json"), "data": env.get("data"), "graphql": env.get("graphql")}, sort_keys=True, default=str)
    return any(v and str(v) in wire for v in values)


def _wire_signature(env: dict[str, Any]) -> str:
    return json.dumps({"method": env.get("method"), "url": env.get("url"), "body": env.get("body"), "graphql": env.get("graphql")}, sort_keys=True, default=str)


def _looks_like_id(value: Any) -> bool:
    s = str(value or "")
    if len(s) < 3: return False
    if re.fullmatch(r"\d{3,}", s): return True
    if re.fullmatch(r"[0-9a-fA-F-]{8,}", s): return True
    if looks_like_business_id(s) or looks_like_opaque_id(s): return True
    # Avoid treating ordinary route words such as /api or /user as object IDs.
    # Path-like identifiers must carry an instance marker (digits, underscore,
    # hyphen, or a known generated prefix).
    if re.search(r"(?i)^(w_|q_|key_|tmpl_|ben_|chal_|acct_|usr_|wallet_|quote_|case_|intent_|appr_|flow_)", s):
        return True
    if re.search(r"\d", s) and re.search(r"(?i)(id|key|wallet|acct|user|quote|tmpl|ben|chal|kyc|wd|api|case|intent|approval|flow)", s):
        return True
    return False


def _norm_path(path: Any) -> str:
    return str(path or "").replace("[", ".").replace("]", "").lower()


def _last_token(path: Any) -> str:
    parts = re.split(r"[.:/]+", str(path or ""))
    return parts[-1] if parts else ""


def _cast_like(old: Any, new: str) -> Any:
    if isinstance(old, int):
        try: return int(new)
        except Exception: return new
    return new


def _dedupe_ids(ids: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for item in ids:
        value = str(item.get("value") or "")
        path = str(item.get("path") or "object")
        if not value: continue
        key = (path, value)
        if key in seen: continue
        seen.add(key)
        clean = dict(item); clean["value"] = value; clean["path"] = path
        out.append(clean)
    return out
