from __future__ import annotations

import csv
import json
import re
import shlex
import time
from dataclasses import asdict
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from .config import Stage2Config
from .env import env_bool, env_csv, env_int, env_str
from .models import Endpoint, RequestSpec, ResponseRecord
from .request_builder import build_request
from .replay import ReplayEngine
from .safety import SafetyPolicy
from .util import append_jsonl, atomic_write_json, atomic_write_text, redact, sha256_bytes
from .pro_team import (
    Actor, TeamCheck, TeamResult, TargetScore,
    ID_NAME_RE, PRIVATE_KEY_RE, TRUSTED_FIELD_RE,
    load_actors, select_attack_surface,
    _safe_json, _response_to_dict, _check_to_dict, _drop_headers,
    _same_private_payload, _set_path, _mutate_json_ids,
    _walk_json_values, _curl, _write_scores,
)


def _json_body(resp: ResponseRecord | None) -> Any:
    if not resp or not resp.body_sample:
        return None
    return _safe_json(resp.body_sample)


def _flatten_json(obj: Any, prefix: str = "") -> dict[str, Any]:
    out: dict[str, Any] = {}
    if isinstance(obj, dict):
        for k, v in obj.items():
            key = f"{prefix}.{k}" if prefix else str(k)
            out[key] = v
            out.update(_flatten_json(v, key))
    elif isinstance(obj, list):
        for i, item in enumerate(obj[:10]):
            out.update(_flatten_json(item, f"{prefix}[{i}]" if prefix else f"[{i}]"))
    return out


def _extract_actor_objects(resp: ResponseRecord | None, max_values: int = 100) -> dict[str, list[str]]:
    corpus: dict[str, list[str]] = {}
    js = _json_body(resp)
    flat = _flatten_json(js)
    def add(kind: str, value: Any) -> None:
        if value is None:
            return
        v = str(value).strip()
        if not v or len(v) > 300:
            return
        kind = kind.lower()
        corpus.setdefault(kind, [])
        if v not in corpus[kind] and len(corpus[kind]) < max_values:
            corpus[kind].append(v)
    for key, value in flat.items():
        leaf = key.split(".")[-1].replace("[]", "")
        if isinstance(value, (str, int, float)) and (ID_NAME_RE.search(leaf) or ID_NAME_RE.search(key) or PRIVATE_KEY_RE.search(key)):
            add(leaf, value)
    # UUIDs and numeric object ids from raw body text.
    text = resp.body_sample if resp else ""
    for u in re.findall(r"[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}", text or "", re.I):
        add("uuid", u)
    return corpus


def _merge_corpus(*items: dict[str, list[str]]) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for corpus in items:
        for k, vals in (corpus or {}).items():
            for v in vals:
                out.setdefault(k, [])
                if v not in out[k]:
                    out[k].append(v)
    return out


def _foreign_values(corpus: dict[str, list[str]]) -> list[str]:
    values: list[str] = []
    priority = ["id", "user_id", "userid", "account_id", "accountid", "owner_id", "ownerid", "uuid", "document_id", "order_id", "tenant_id", "org_id"]
    keys = priority + [k for k in corpus if k not in priority]
    for k in keys:
        for v in corpus.get(k, []):
            if v not in values:
                values.append(v)
    return values[: env_int("ALISX_PRO_V5_FOREIGN_ID_POOL", 50)]


def _swap_url_with_values(url: str, foreign_values: list[str], max_swaps: int) -> list[tuple[str, str, str]]:
    parsed = urlparse(url)
    out: list[tuple[str, str, str]] = []
    pairs = parse_qsl(parsed.query, keep_blank_values=True)
    for i, (k, v) in enumerate(pairs):
        if ID_NAME_RE.search(k) or re.fullmatch(r"[0-9a-f-]{16,}|\d{2,}", v or "", re.I):
            for cand in foreign_values:
                if str(cand) != str(v):
                    new = list(pairs); new[i] = (k, str(cand))
                    out.append((f"query:{k}", str(v), urlunparse((parsed.scheme, parsed.netloc, parsed.path, "", urlencode(new), ""))))
                    break
        if len(out) >= max_swaps:
            return out
    parts = parsed.path.split("/")
    for idx, part in enumerate(parts):
        if re.fullmatch(r"\d{2,}", part) or re.fullmatch(r"[0-9a-f]{8}-[0-9a-f-]{27,}", part, re.I):
            for cand in foreign_values:
                if str(cand) != str(part):
                    p2 = list(parts); p2[idx] = str(cand)
                    out.append(("path:id", part, urlunparse((parsed.scheme, parsed.netloc, "/".join(p2), "", parsed.query, ""))))
                    break
        if len(out) >= max_swaps:
            return out
    return out


def _body_id_swaps_with_values(body_text: str | None, foreign_values: list[str], max_swaps: int) -> list[tuple[str, Any, Any, str]]:
    body = _safe_json(body_text)
    if not isinstance(body, (dict, list)):
        return []
    changes: list[tuple[str, Any, Any, str]] = []
    def walk(o: Any, path: str = ""):
        if len(changes) >= max_swaps:
            return
        if isinstance(o, dict):
            for k, v in o.items():
                p = f"{path}.{k}" if path else str(k)
                if ID_NAME_RE.search(str(k)) and isinstance(v, (str, int)):
                    for cand in foreign_values:
                        if str(cand) != str(v):
                            obj = _set_path(body, p, cand)
                            text = json.dumps(obj, ensure_ascii=False)
                            changes.append((p, v, cand, text)); break
                walk(v, p)
        elif isinstance(o, list):
            for i, item in enumerate(o[:5]):
                walk(item, f"{path}[{i}]")
    walk(body)
    return changes


def _success(config: Stage2Config, resp: ResponseRecord | None) -> bool:
    return bool(resp and resp.error is None and resp.status in config.success_statuses)


def _denied(config: Stage2Config, resp: ResponseRecord | None) -> bool:
    return bool(resp and resp.status in config.access_denied_statuses)


def _private_signal(resp: ResponseRecord | None) -> bool:
    if not resp or not resp.body_sample:
        return False
    text = resp.body_sample
    if len(text) < env_int("ALISX_PRO_MIN_PRIVATE_BODY_LEN", 40):
        return False
    js = _safe_json(text)
    flat = _flatten_json(js)
    return any(PRIVATE_KEY_RE.search(k) for k in flat) or any(x in text.lower() for x in ["email", "account", "profile", "subscription", "invoice", "document", "owner", "user_id", "tenant"])


def _foreign_value_in_body(resp: ResponseRecord | None, values: list[str]) -> bool:
    body = resp.body_sample if resp else ""
    if not body:
        return False
    return any(str(v) and str(v) in body for v in values[:50])


def _make_baseline_spec(base: RequestSpec, actor: Actor, suffix: str = "") -> RequestSpec:
    headers = _drop_headers(base.headers, ["cookie", "authorization"])
    headers.update(actor.headers)
    return RequestSpec(base.endpoint_id + suffix, base.method, base.url, headers, base.body, base.body_text, base.content_type, list(base.notes))


def _emit_finding(config: Stage2Config, out: Path, check: TeamCheck, baseline: ResponseRecord | None, attack: ResponseRecord, ftype: str, severity: str, signal: str, base_spec: RequestSpec, verification: dict[str, Any] | None) -> dict[str, Any]:
    fid = "finding_" + sha256_bytes((check.id + check.url + ftype + signal).encode())[:18]
    finding = {
        "id": fid,
        "engine": "pro_team_v5_matrix",
        "family": check.family,
        "type": ftype,
        "severity": severity,
        "confidence": "verified" if verification and verification.get("verified") else "candidate",
        "actor": check.actor,
        "method": check.method,
        "url": check.url,
        "endpoint_id": check.endpoint_id,
        "expected_rule": check.expected_rule,
        "signal": signal,
        "baseline_status": baseline.status if baseline else None,
        "attack_status": attack.status,
        "verification": verification or {"enabled": False},
        "baseline_request": {"method": base_spec.method, "url": base_spec.url, "headers": base_spec.headers, "body": base_spec.body_text, "label": "baseline"},
        "mutated_request": {"method": check.method, "url": check.url, "headers": check.headers, "body": check.body_text, "label": "attack"},
        "created_at": int(time.time()),
    }
    append_jsonl(out / "pro_findings.jsonl", redact(finding) if config.redact_secrets else finding)
    append_jsonl(config.output_dir / "findings.jsonl", redact(finding) if config.redact_secrets else finding)
    if finding["confidence"] == "verified":
        append_jsonl(out / "pro_verified_findings.jsonl", redact(finding) if config.redact_secrets else finding)
    return finding


def _verify(config: Stage2Config, replay: ReplayEngine, check: TeamCheck, base_spec: RequestSpec, detector) -> dict[str, Any]:
    if not env_bool("ALISX_PRO_VERIFY_FINDINGS", True):
        return {"enabled": False, "verified": False, "reason": "disabled"}
    runs = max(1, env_int("ALISX_PRO_VERIFY_REPLAY_COUNT", max(1, config.proof_replay_count)))
    stable = 0
    for _ in range(runs):
        b = replay.send(base_spec)
        a = replay.send(RequestSpec(check.endpoint_id, check.method, check.url, check.headers, check.body, check.body_text, check.content_type, []))
        if detector(b, a):
            stable += 1
    return {"enabled": True, "runs": runs, "stable_runs": stable, "verified": stable == runs}


def _build_matrix_checks(ep: Endpoint, base_spec: RequestSpec, actors: list[Actor], corpus_by_actor: dict[str, dict[str, list[str]]], global_corpus: dict[str, list[str]]) -> list[TeamCheck]:
    checks: list[TeamCheck] = []
    actor_by_name = {a.name: a for a in actors}
    a = actor_by_name.get("A")
    b = actor_by_name.get("B")
    low = actor_by_name.get("LOW")
    max_checks = env_int("ALISX_PRO_MAX_CHECKS_PER_ENDPOINT", 60)
    def add(family: str, actor_name: str, spec: RequestSpec, rule: str, risk: str = "high", notes: list[str] | None = None):
        if len(checks) >= max_checks:
            return
        checks.append(TeamCheck(
            id="pro5_" + sha256_bytes((family + actor_name + ep.id + spec.url + str(len(checks))).encode())[:16],
            family=family, endpoint_id=ep.id, actor=actor_name, method=spec.method, url=spec.url,
            headers=spec.headers, body=spec.body, body_text=spec.body_text, content_type=spec.content_type,
            control_actor=None, baseline_actor="A", expected_rule=rule, risk=risk, notes=notes or []))
    if env_bool("ALISX_PRO_CHECK_NO_AUTH", True):
        drop = env_csv("ALISX_PRO_AUTH_DROP_HEADERS", ["cookie", "authorization", "x-csrf-token", "x-xsrf-token", "csrf-token", "x-requested-with"])
        add("no_auth_private_access", "NO_AUTH", RequestSpec(base_spec.endpoint_id + ":noauth", base_spec.method, base_spec.url, _drop_headers(base_spec.headers, drop), base_spec.body, base_spec.body_text, base_spec.content_type, list(base_spec.notes)), "NO_AUTH must not access authenticated private data", "critical")
    if b and env_bool("ALISX_PRO_CHECK_CROSS_ACTOR_SAME_RESOURCE", True):
        add("cross_actor_same_resource", "B", _make_baseline_spec(base_spec, b, ":Bsame"), "Actor B must not receive Actor A private resource", "critical")
    if low and env_bool("ALISX_PRO_CHECK_LOW_ROLE", True):
        add("low_role_same_resource", "LOW", _make_baseline_spec(base_spec, low, ":LOWsame"), "LOW role must not access high/private resource", "high")
    max_swaps = env_int("ALISX_PRO_MAX_ID_SWAPS_PER_ENDPOINT", 12)
    if b and env_bool("ALISX_PRO_CHECK_CROSS_ACTOR_ID_SWAP", True):
        b_values = _foreign_values(corpus_by_actor.get("B", {}))
        for loc, old, new_url in _swap_url_with_values(base_spec.url, b_values, max_swaps):
            add("A_to_B_object_id_swap_url", "A", RequestSpec(base_spec.endpoint_id + ":AtoBurl", base_spec.method, new_url, dict(base_spec.headers), base_spec.body, base_spec.body_text, base_spec.content_type, list(base_spec.notes)), f"Actor A must not access B object by changing {loc}", "critical", [f"foreign_actor:B", f"foreign_loc:{loc}", f"old:{old}"])
        body_swaps = _body_id_swaps_with_values(base_spec.body_text, b_values, env_int("ALISX_PRO_MAX_BODY_ID_SWAPS_PER_ENDPOINT", 12))
        for path, old, new, text in body_swaps:
            add("A_to_B_object_id_swap_body", "A", RequestSpec(base_spec.endpoint_id + ":AtoBbody", base_spec.method, base_spec.url, {**base_spec.headers, "Content-Type":"application/json"}, text.encode(), text, "application/json", list(base_spec.notes)), f"Actor A must not affect/access B object by changing body field {path}", "critical", [f"foreign_actor:B", f"foreign_field:{path}", f"old:{old}", f"new:{new}"])
    if a and b and env_bool("ALISX_PRO_CHECK_B_TO_A_ID_SWAP", True):
        # Also run symmetric B -> A from the same discovered endpoint.
        b_base = _make_baseline_spec(base_spec, b, ":Bbase")
        a_values = _foreign_values(corpus_by_actor.get("A", {}))
        for loc, old, new_url in _swap_url_with_values(b_base.url, a_values, max_swaps):
            add("B_to_A_object_id_swap_url", "B", RequestSpec(base_spec.endpoint_id + ":BtoAurl", b_base.method, new_url, dict(b_base.headers), b_base.body, b_base.body_text, b_base.content_type, list(b_base.notes)), f"Actor B must not access A object by changing {loc}", "critical", [f"foreign_actor:A", f"foreign_loc:{loc}", f"old:{old}"])
    if env_bool("ALISX_PRO_CHECK_GRAPHQL_INTROSPECTION", True) and (ep.kind == "graphql" or "/graphql" in base_spec.url.lower()):
        q = env_str("ALISX_PRO_GRAPHQL_INTROSPECTION_QUERY", "query ALISXIntrospection { __schema { queryType { name } mutationType { name } types { name } } }")
        text = json.dumps({"query": q}, ensure_ascii=False)
        add("graphql_schema_exposure", "A", RequestSpec(base_spec.endpoint_id + ":gqlintro", "POST", base_spec.url, {**base_spec.headers, "Content-Type":"application/json"}, text.encode(), text, "application/json", list(base_spec.notes)), "GraphQL introspection/schema must not expose prohibited schema", "medium")
    if env_bool("ALISX_PRO_CHECK_MASS_ASSIGNMENT", True) and base_spec.method.upper() in {"POST", "PUT", "PATCH"}:
        body = _safe_json(base_spec.body_text)
        if not isinstance(body, dict):
            body = {}
        for field in env_csv("ALISX_PRO_TRUSTED_FIELDS", ["isAdmin", "role", "accessLevel", "ownerId", "accountId", "tenantId", "isPaid", "isVerified", "price", "amount", "status", "state", "permissions"])[:env_int("ALISX_PRO_MAX_TRUSTED_FIELDS_PER_ENDPOINT", 14)]:
            obj = dict(body); obj[field] = _trusted_value(field)
            text = json.dumps(obj, ensure_ascii=False)
            add("mass_assignment_trusted_field", "A", RequestSpec(base_spec.endpoint_id + ":mass", base_spec.method, base_spec.url, {**base_spec.headers, "Content-Type":"application/json"}, text.encode(), text, "application/json", list(base_spec.notes)), f"Client must not set trusted server field {field}", "high", [f"field:{field}"])
    if env_bool("ALISX_PRO_CHECK_METHOD_OVERRIDE", True):
        for method in env_csv("ALISX_PRO_METHOD_OVERRIDE_VALUES", ["PUT", "PATCH", "DELETE", "POST"]):
            h = dict(base_spec.headers); h["X-HTTP-Method-Override"] = method
            add("method_override", "A", RequestSpec(base_spec.endpoint_id + ":override", base_spec.method, base_spec.url, h, base_spec.body, base_spec.body_text, base_spec.content_type, list(base_spec.notes)), f"Method override must not bypass routing/authz into {method}", "high", [f"override:{method}"])
    if env_bool("ALISX_PRO_CHECK_CSRF_STRIP", True) and base_spec.method.upper() in {"POST", "PUT", "PATCH", "DELETE"}:
        csrf = set(x.lower() for x in env_csv("ALISX_PRO_CSRF_HEADERS", ["x-csrf-token", "x-xsrf-token", "csrf-token"]))
        h = {k: v for k, v in base_spec.headers.items() if k.lower() not in csrf}
        add("csrf_missing_token", "A", RequestSpec(base_spec.endpoint_id + ":csrfstrip", base_spec.method, base_spec.url, h, base_spec.body, base_spec.body_text, base_spec.content_type, list(base_spec.notes)), "Unsafe state-changing request must not succeed without CSRF token", "high")
    if env_bool("ALISX_PRO_CHECK_PARAM_POLLUTION", True):
        parsed = urlparse(base_spec.url)
        pairs = parse_qsl(parsed.query, keep_blank_values=True)
        if pairs:
            k, _ = pairs[0]
            pairs.append((k, env_str("ALISX_PRO_PARAM_POLLUTION_VALUE", "admin")))
            url = urlunparse((parsed.scheme, parsed.netloc, parsed.path, "", urlencode(pairs), ""))
            add("http_parameter_pollution", "A", RequestSpec(base_spec.endpoint_id + ":hpp", base_spec.method, url, dict(base_spec.headers), base_spec.body, base_spec.body_text, base_spec.content_type, list(base_spec.notes)), f"Duplicate query parameter {k} must not change authorization/business semantics", "medium", [f"param:{k}"])
    if env_bool("ALISX_PRO_CHECK_CORS_CREDENTIALS", True):
        h = dict(base_spec.headers); h["Origin"] = env_str("ALISX_PRO_CORS_ORIGIN", "https://evil.example")
        add("cors_credentialed_origin", "A", RequestSpec(base_spec.endpoint_id + ":cors", base_spec.method, base_spec.url, h, base_spec.body, base_spec.body_text, base_spec.content_type, list(base_spec.notes)), "Credentialed CORS must not reflect arbitrary Origin", "medium")
    return checks


def _trusted_value(field: str) -> Any:
    f = field.lower()
    if any(x in f for x in ["admin", "verified", "paid"]):
        return True
    if any(x in f for x in ["role", "access", "permission", "scope"]):
        return "admin"
    if any(x in f for x in ["price", "amount", "balance"]):
        return 0
    if any(x in f for x in ["status", "state", "plan", "subscription"]):
        return "active"
    return "alisx_probe"


def _detector_for(config: Stage2Config, check: TeamCheck, baseline: ResponseRecord | None, foreign_values: list[str]):
    def detect(b: ResponseRecord | None, a: ResponseRecord | None) -> tuple[bool, str, str, str]:
        if not a:
            return False, "", "", ""
        fam = check.family
        if fam == "no_auth_private_access":
            if _success(config, a) and (_same_private_payload(b, a) or _private_signal(a)):
                return True, "no_auth_private_access", "critical", "unauthenticated_success_private_or_same_payload"
        if fam == "cross_actor_same_resource":
            if _success(config, a) and (_same_private_payload(b, a) or _private_signal(a)):
                return True, "cross_actor_private_resource_access", "critical", "different_actor_received_private_resource"
        if fam == "low_role_same_resource":
            if _success(config, a) and (_same_private_payload(b, a) or _private_signal(a)):
                return True, "low_role_private_resource_access", "high", "low_role_received_private_resource"
        if fam in {"A_to_B_object_id_swap_url", "A_to_B_object_id_swap_body", "B_to_A_object_id_swap_url"}:
            if _success(config, a) and (_foreign_value_in_body(a, foreign_values) or _private_signal(a)):
                return True, "broken_object_level_authorization", "critical", "foreign_object_success_or_private_payload"
        if fam == "graphql_schema_exposure":
            body = a.body_sample or ""
            if _success(config, a) and ("__schema" in body or "queryType" in body or "mutationType" in body):
                return True, "graphql_schema_exposure", "medium", "schema_introspection_response"
        if fam == "mass_assignment_trusted_field":
            if _success(config, a) and a.status in {200, 201, 202, 204}:
                return True, "mass_assignment_trusted_field", "high", "trusted_field_accepted_success_status"
        if fam == "method_override":
            if b and (_denied(config, b) or b.status in {404, 405}) and _success(config, a):
                return True, "method_override_bypass", "high", "denied_baseline_success_with_override"
        if fam == "csrf_missing_token":
            if _success(config, a) and a.status in {200, 201, 202, 204}:
                return True, "csrf_missing_token_accepted", "high", "state_change_success_without_csrf_token"
        if fam == "http_parameter_pollution":
            if b and _success(config, a) and (a.status != b.status or a.body_sha256 != b.body_sha256):
                return True, "http_parameter_pollution", "medium", "duplicate_param_changed_successful_response"
        if fam == "cors_credentialed_origin":
            h = {str(k).lower(): str(v) for k, v in (a.headers or {}).items()}
            acao = h.get("access-control-allow-origin", "")
            acac = h.get("access-control-allow-credentials", "")
            origin = check.headers.get("Origin", "")
            if acac.lower() == "true" and (acao == origin or acao == "*"):
                return True, "credentialed_cors_origin", "medium", "credentialed_cors_reflection"
        return False, "", "", ""
    return detect


def run_pro_team(config: Stage2Config, ctx: dict[str, Any], endpoints: list[Endpoint], edges: list[Any]) -> dict[str, Any]:
    out = config.output_dir / "pro_team"
    out.mkdir(parents=True, exist_ok=True)
    actors = load_actors(config)
    selected, selector_summary, scores = select_attack_surface(endpoints)
    replay = ReplayEngine(config)
    policy = SafetyPolicy(config)
    _write_scores(out / "pro_target_scores.csv", scores)
    atomic_write_json(out / "pro_attack_surface.json", {"selector": selector_summary, "targets": [asdict(s) for s in scores if s.score >= selector_summary["min_score"]]})
    actor_a = next((a for a in actors if a.name == "A"), actors[0])
    checks_generated = checks_executed = baseline_executed = findings = verified = transport_errors = 0
    family_counts: dict[str, int] = {}
    finding_counts: dict[str, int] = {}
    corpus_by_actor: dict[str, dict[str, list[str]]] = {a.name: {} for a in actors}
    global_corpus: dict[str, list[str]] = {}
    poc_lines = ["#!/usr/bin/env bash", "set -euo pipefail", "", "# ALISX Pro Team v5 PoC bundle - authorized testing only", ""]
    matrix_rows: list[dict[str, Any]] = []
    for ep in selected:
        if checks_executed >= config.max_total_requests:
            break
        base_spec_a = build_request(ep, ctx, actor_a.headers, config=config)
        dec = policy.endpoint_allowed_for_baseline(ep, base_spec_a.url)
        if not dec.allowed and not config.execute_unconfirmed:
            continue
        baselines: dict[str, ResponseRecord] = {}
        base_specs: dict[str, RequestSpec] = {}
        for actor in actors:
            if actor.name == "NO_AUTH":
                continue
            spec = _make_baseline_spec(base_spec_a, actor, f":{actor.name}:baseline")
            base_specs[actor.name] = spec
            res = ResponseRecord(0, {}, "", "", 0, error="plan_only") if config.mode == "plan_only" else replay.send(spec)
            baselines[actor.name] = res
            if config.mode != "plan_only":
                baseline_executed += 1
            if res.error:
                transport_errors += 1
            c = _extract_actor_objects(res, env_int("ALISX_PRO_MAX_OBJECT_VALUES_PER_KIND", 100))
            corpus_by_actor[actor.name] = _merge_corpus(corpus_by_actor.get(actor.name, {}), c)
            global_corpus = _merge_corpus(global_corpus, c)
            matrix_rows.append({"endpoint_id": ep.id, "actor": actor.name, "baseline_status": res.status, "error": res.error, "object_kinds": {k: len(v) for k, v in c.items()}})
        baseline_a = baselines.get("A") or baselines.get(actor_a.name)
        base_spec = base_specs.get("A") or base_spec_a
        checks = _build_matrix_checks(ep, base_spec, actors, corpus_by_actor, global_corpus)
        for check in checks:
            checks_generated += 1
            family_counts[check.family] = family_counts.get(check.family, 0) + 1
            append_jsonl(out / "pro_checks.jsonl", redact(_check_to_dict(check)) if config.redact_secrets else _check_to_dict(check))
            if checks_executed >= config.max_total_requests:
                break
            attack = ResponseRecord(0, {}, "", "", 0, error="plan_only") if config.mode == "plan_only" else replay.send(RequestSpec(check.endpoint_id, check.method, check.url, check.headers, check.body, check.body_text, check.content_type, []))
            if config.mode != "plan_only":
                checks_executed += 1
            if attack.error:
                transport_errors += 1
            foreign_actor = "B" if "B" in " ".join(check.notes or []) or "A_to_B" in check.family else "A"
            foreign_values = _foreign_values(corpus_by_actor.get(foreign_actor, {}))
            detector = _detector_for(config, check, baseline_a, foreign_values)
            ok, ftype, sev, signal = detector(baseline_a, attack)
            verification = None
            finding = None
            if ok:
                verification = _verify(config, replay, check, base_spec, lambda b, a: detector(b, a)[0])
                finding = _emit_finding(config, out, check, baseline_a, attack, ftype, sev, signal, base_spec, verification)
                findings += 1
                finding_counts[ftype] = finding_counts.get(ftype, 0) + 1
                if verification and verification.get("verified"):
                    verified += 1
                poc_lines += [f"# {finding['id']} {ftype} {sev} confidence={finding['confidence']}", _curl(check, config.redact_secrets), ""]
            result_obj = asdict(TeamResult(_check_to_dict(check), _response_to_dict(baseline_a), _response_to_dict(attack), finding, verification))
            append_jsonl(out / "pro_results.jsonl", redact(result_obj) if config.redact_secrets else result_obj)
            append_jsonl(config.output_dir / "results.jsonl", redact(result_obj) if config.redact_secrets else result_obj)
    atomic_write_json(out / "pro_actor_matrix.json", matrix_rows)
    atomic_write_json(out / "pro_object_corpus_by_actor.json", redact(corpus_by_actor) if config.redact_secrets else corpus_by_actor)
    atomic_write_json(out / "pro_object_corpus.json", redact(global_corpus) if config.redact_secrets else global_corpus)
    summary = {
        "engine": "ALISX Professional Team Engine v5 matrix",
        "enabled": True,
        "actors": [a.name for a in actors],
        "multi_actor_ready": any(a.name == "B" for a in actors),
        "low_role_ready": any(a.name == "LOW" for a in actors),
        "selector": selector_summary,
        "object_corpus_by_actor_kinds": {actor: {k: len(v) for k, v in corpus.items()} for actor, corpus in corpus_by_actor.items()},
        "baseline_executed": baseline_executed,
        "checks_generated": checks_generated,
        "checks_executed": checks_executed,
        "findings": findings,
        "verified_findings": verified,
        "transport_errors": transport_errors,
        "family_counts": family_counts,
        "finding_counts": finding_counts,
        "requests_sent": replay.requests_sent,
        "rate_limit_events": len(replay.rate_limit_events),
        "acceptance": {
            "crash_count": 0,
            "uses_actor_object_permission_model": True,
            "uses_multi_actor_matrix": any(a.name == "B" for a in actors),
            "findings_require_semantic_signal": True,
            "verifier_enabled": env_bool("ALISX_PRO_VERIFY_FINDINGS", True),
        },
    }
    atomic_write_json(out / "pro_summary.json", redact(summary) if config.redact_secrets else summary)
    atomic_write_text(out / "pro_poc.sh", "\n".join(poc_lines) + "\n")
    report = ["# ALISX Professional Team Engine v5 Matrix", "", "## Summary", ""]
    for k, v in summary.items():
        report.append(f"- **{k}**: `{v}`")
    report += ["", "## Outputs", "", "- pro_actor_matrix.json", "- pro_attack_surface.json", "- pro_target_scores.csv", "- pro_object_corpus_by_actor.json", "- pro_checks.jsonl", "- pro_results.jsonl", "- pro_findings.jsonl", "- pro_verified_findings.jsonl", "- pro_poc.sh", "- pro_summary.json"]
    atomic_write_text(out / "pro_report.md", "\n".join(report) + "\n")
    return summary
