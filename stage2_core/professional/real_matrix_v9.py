
from __future__ import annotations
import json, time, re
from dataclasses import asdict
from typing import Any
from urllib.parse import urlparse, parse_qsl, urlencode, urlunparse
from stage2_core.config import Stage2Config
from stage2_core.models import Endpoint, RequestSpec, ResponseRecord
from stage2_core.replay import ReplayEngine
from stage2_core.env import env_bool, env_int, env_csv, env_str
from stage2_core.util import atomic_write_json, append_jsonl, redact, sha256_bytes
from .actors import load_professional_actors
from .workflow_ingest import load_captured_workflow_endpoints
from .corpus import extract_objects, private_signal, safe_json, flatten
from .target_intel import score_endpoint
from .models import ObjectRef

SUCCESS = {200, 201, 202, 204}
DENIED = {401, 403, 404, 405}
ID_VALUE_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|\b\d{2,}\b", re.I)
ID_KEY_RE = re.compile(r"(^id$|_id$|id$|uuid|guid|user|account|owner|tenant|org|organization|order|invoice|document|file|message|ticket|subscription|payment|address|profile|project|team)", re.I)

def _success(r: ResponseRecord | None) -> bool:
    return bool(r and r.error is None and r.status in SUCCESS)

def _denied(r: ResponseRecord | None) -> bool:
    return bool(r and r.status in DENIED)

def _header_no_auth(headers: dict[str, str]) -> dict[str, str]:
    drops = {"cookie", "authorization", "x-csrf-token", "x-xsrf-token", "csrf-token", "x-requested-with"}
    return {k: v for k, v in headers.items() if k.lower() not in drops}

def _actor_headers(actors, name: str) -> dict[str, str]:
    a = next((x for x in actors if x.name == name), None)
    return dict(a.headers) if a else {}

def _make_spec(ep: Endpoint, actor_headers: dict[str, str], suffix: str = "") -> RequestSpec:
    rec = ep.metadata.get("recorded_request") if isinstance(ep.metadata, dict) else None
    if isinstance(rec, dict):
        url = str(rec.get("url") or ep.raw_url)
        method = str(rec.get("method") or ep.method or "GET").upper()
        headers = {str(k): str(v) for k, v in (rec.get("headers") or {}).items()} if isinstance(rec.get("headers"), dict) else {}
        headers = {k: v for k, v in headers.items() if k.lower() not in {"cookie", "authorization"}}
        headers.update(actor_headers)
        body_text = rec.get("body_text")
        if body_text is None:
            body_text = rec.get("postData")
        body_text = str(body_text) if body_text is not None else None
        ctype = str(rec.get("content_type") or headers.get("Content-Type") or headers.get("content-type") or ep.content_type or "")
    else:
        url = ep.raw_url
        method = ep.method.upper()
        headers = dict(actor_headers)
        body_text = None
        ctype = ep.content_type or ""
    body = body_text.encode("utf-8") if body_text is not None else None
    return RequestSpec(ep.id + suffix, method, url, headers, body, body_text, ctype, [])

def _recorded_response(ep: Endpoint) -> ResponseRecord | None:
    rr = ep.metadata.get("recorded_response") if isinstance(ep.metadata, dict) else None
    if not isinstance(rr, dict):
        return None
    return ResponseRecord(status=int(rr.get("status") or 0), headers={str(k): str(v) for k, v in (rr.get("headers") or {}).items()} if isinstance(rr.get("headers"), dict) else {}, body_sample=str(rr.get("body_sample") or ""), body_sha256=str(rr.get("body_sha256") or ""), elapsed_seconds=0.0, content_type=str(rr.get("content_type") or ""))

def _owner(ep: Endpoint) -> str:
    return str(ep.metadata.get("recorded_actor") or "A") if isinstance(ep.metadata, dict) else "A"

def _route_sig(ep: Endpoint) -> str:
    parsed = urlparse(ep.raw_url or "")
    path = ID_VALUE_RE.sub("{id}", parsed.path)
    keys = sorted(k for k, _ in parse_qsl(parsed.query, keep_blank_values=True) if ID_KEY_RE.search(k))
    return f"{ep.method.upper()} {parsed.netloc.lower()} {path}?{'&'.join(keys)}"

def _body_values(text: str | None) -> list[str]:
    vals: list[str] = []
    data = safe_json(text)
    if data is not None:
        for k, v in flatten(data).items():
            leaf = k.split(".")[-1]
            if isinstance(v, (str, int)) and (ID_KEY_RE.search(leaf) or ID_KEY_RE.search(k)):
                s = str(v)
                if s not in vals: vals.append(s)
    for m in ID_VALUE_RE.findall(text or ""):
        if m not in vals: vals.append(m)
    return vals[:100]

def _url_values(url: str) -> list[str]:
    vals: list[str] = []
    parsed = urlparse(url)
    for k, v in parse_qsl(parsed.query, keep_blank_values=True):
        if ID_KEY_RE.search(k) or ID_VALUE_RE.fullmatch(v or ""):
            if v not in vals: vals.append(v)
    for part in parsed.path.split("/"):
        if ID_VALUE_RE.fullmatch(part or ""):
            if part not in vals: vals.append(part)
    return vals[:100]

def _replace_values_in_url(url: str, owned: list[str], foreign: list[str]) -> tuple[str, dict[str, str]] | None:
    if not owned or not foreign: return None
    parsed = urlparse(url); path = parsed.path; query = parsed.query
    for ov in owned:
        for fv in foreign:
            if ov and fv and ov != fv:
                if ov in path:
                    return urlunparse((parsed.scheme, parsed.netloc, path.replace(ov, fv, 1), "", query, "")), {"old": ov, "new": fv, "location": "path"}
                if ov in query:
                    return urlunparse((parsed.scheme, parsed.netloc, path, "", query.replace(ov, fv, 1), "")), {"old": ov, "new": fv, "location": "query"}
    return None

def _replace_values_in_json(body_text: str | None, owned: list[str], foreign: list[str]) -> tuple[str, dict[str, str]] | None:
    if not body_text or not owned or not foreign: return None
    data = safe_json(body_text)
    if not isinstance(data, (dict, list)): return None
    import copy
    def walk(o, path):
        if isinstance(o, dict):
            for k, v in o.items():
                if isinstance(v, (str, int)) and str(v) in owned:
                    fv = next((x for x in foreign if x != str(v)), None)
                    if fv is not None: return path + [k], str(v), fv
                r = walk(v, path + [k])
                if r: return r
        elif isinstance(o, list):
            for i, item in enumerate(o[:30]):
                r = walk(item, path + [i])
                if r: return r
        return None
    hit = walk(data, [])
    if not hit: return None
    path, old, new = hit
    mutated = copy.deepcopy(data); cur = mutated
    for p in path[:-1]: cur = cur[p]
    cur[path[-1]] = new
    return json.dumps(mutated, ensure_ascii=False), {"old": old, "new": new, "field": ".".join(map(str, path))}

def _copy_with(spec: RequestSpec, *, actor_headers: dict[str, str] | None = None, no_auth: bool = False, url: str | None = None, body_text: Any = "__KEEP__", method: str | None = None, header_update: dict[str, str | None] | None = None, suffix: str = "") -> RequestSpec:
    headers = dict(spec.headers)
    if no_auth: headers = _header_no_auth(headers)
    if actor_headers is not None:
        headers = _header_no_auth(headers); headers.update(actor_headers)
    for k, v in (header_update or {}).items():
        if v is None: headers = {hk: hv for hk, hv in headers.items() if hk.lower() != k.lower()}
        else: headers[k] = str(v)
    bt = spec.body_text if body_text == "__KEEP__" else body_text
    body = bt.encode("utf-8") if isinstance(bt, str) else None
    return RequestSpec(spec.endpoint_id + suffix, method or spec.method, url or spec.url, headers, body, bt if isinstance(bt, str) else None, spec.content_type, list(spec.notes))

def _contains_any(resp: ResponseRecord | None, values: list[str]) -> bool:
    body = resp.body_sample if resp else ""
    return bool(body and any(v and str(v) in body for v in values[:80]))

def _same_body(a: ResponseRecord | None, b: ResponseRecord | None) -> bool:
    return bool(a and b and a.body_sha256 and a.body_sha256 == b.body_sha256)

def _field_value(resp: ResponseRecord | None, field: str, value: str) -> bool:
    data = safe_json(resp.body_sample if resp else "")
    if data is None: return False
    leaf = field.split(".")[-1].lower()
    for k, v in flatten(data).items():
        if k.split(".")[-1].lower() == leaf and str(v).lower() == str(value).lower(): return True
    return False

def _finding(ftype: str, severity: str, check: dict[str, Any], owner_resp: ResponseRecord | None, attack: ResponseRecord, verified: bool, signal: str) -> dict[str, Any]:
    fid = "v9_" + sha256_bytes(json.dumps({"t": ftype, "u": check.get("url"), "a": check.get("actor"), "e": check.get("evidence")}, sort_keys=True, default=str).encode())[:24]
    return {"id": fid, "engine": "professional_real_matrix_v9", "type": ftype, "severity": severity, "confidence": "verified" if verified else "candidate", "family": check.get("family"), "actor": check.get("actor"), "owner_actor": check.get("owner_actor"), "endpoint_id": check.get("endpoint_id"), "method": check.get("method"), "url": check.get("url"), "expected_rule": check.get("expected_rule"), "signal": signal, "owner_status": owner_resp.status if owner_resp else None, "attack_status": attack.status, "evidence": check.get("evidence") or {}, "created_at": int(time.time())}

def _verify(replay: ReplayEngine, owner_spec: RequestSpec, attack_spec: RequestSpec, predicate, runs: int) -> bool:
    ok = 0
    for _ in range(max(1, runs)):
        owner = replay.send(owner_spec); attack = replay.send(attack_spec)
        if predicate(owner, attack): ok += 1
    return ok == max(1, runs)

def _write_poc_line(spec: RequestSpec, redact_secrets: bool = True) -> str:
    headers = dict(spec.headers)
    if redact_secrets:
        for k in list(headers):
            if k.lower() in {"cookie", "authorization", "x-csrf-token", "x-xsrf-token"}: headers[k] = "<REDACTED>"
    parts = ["curl", "-i", "-X", spec.method]
    for k, v in headers.items(): parts += ["-H", repr(f"{k}: {v}")]
    if spec.body_text is not None: parts += ["--data-binary", repr(spec.body_text)]
    parts += [repr(spec.url)]
    return " ".join(parts)

def _generate_direct_checks(ep: Endpoint, owner_spec: RequestSpec, owner_actor: str, actors, corpus_by_actor: dict[str, list[ObjectRef]], endpoint_by_sig_actor: dict[tuple[str, str], Endpoint]) -> list[dict[str, Any]]:
    checks=[]; owner_values = _url_values(owner_spec.url) + _body_values(owner_spec.body_text); sig = _route_sig(ep)
    checks.append({"family":"no_auth_access", "actor":"NO_AUTH", "owner_actor":owner_actor, "endpoint_id":ep.id, "method":owner_spec.method, "url":owner_spec.url, "spec":_copy_with(owner_spec, no_auth=True, suffix=":noauth"), "expected_rule":"Unauthenticated actor must not access private owner resource", "severity":"critical", "evidence":{}})
    for a in actors:
        if a.name in {owner_actor, "NO_AUTH"}: continue
        checks.append({"family":"cross_actor_same_resource" if a.name != "LOW" else "low_role_access", "actor":a.name, "owner_actor":owner_actor, "endpoint_id":ep.id, "method":owner_spec.method, "url":owner_spec.url, "spec":_copy_with(owner_spec, actor_headers=a.headers, suffix=":"+a.name), "expected_rule":f"Actor {a.name} must not access {owner_actor} exact recorded resource", "severity":"critical" if a.name != "LOW" else "high", "evidence":{}})
    for foreign in ["A", "B", "LOW"]:
        if foreign == owner_actor: continue
        foreign_ep = endpoint_by_sig_actor.get((sig, foreign)); foreign_values=[]
        if foreign_ep:
            f_spec = _make_spec(foreign_ep, _actor_headers(actors, foreign), ":owner")
            foreign_values += _url_values(f_spec.url) + _body_values(f_spec.body_text)
        foreign_values += [r.value for r in corpus_by_actor.get(foreign, [])]
        foreign_values = list(dict.fromkeys([str(x) for x in foreign_values if str(x)]))[:100]
        if not foreign_values: continue
        hit = _replace_values_in_url(owner_spec.url, owner_values, foreign_values)
        if hit:
            new_url, ev = hit
            checks.append({"family":"object_id_swap", "actor":owner_actor, "owner_actor":owner_actor, "foreign_actor":foreign, "endpoint_id":ep.id, "method":owner_spec.method, "url":new_url, "spec":_copy_with(owner_spec, url=new_url, suffix=":idswap_url"), "expected_rule":f"{owner_actor} must not access {foreign} object by URL ID swap", "severity":"critical", "evidence":ev|{"foreign_actor":foreign}})
        hit_body = _replace_values_in_json(owner_spec.body_text, owner_values, foreign_values)
        if hit_body:
            new_body, ev = hit_body
            checks.append({"family":"object_id_swap_body", "actor":owner_actor, "owner_actor":owner_actor, "foreign_actor":foreign, "endpoint_id":ep.id, "method":owner_spec.method, "url":owner_spec.url, "spec":_copy_with(owner_spec, body_text=new_body, header_update={"Content-Type":"application/json"}, suffix=":idswap_body"), "expected_rule":f"{owner_actor} must not access/modify {foreign} object by JSON ID swap", "severity":"critical", "evidence":ev|{"foreign_actor":foreign}})
    if owner_spec.method.upper() in {"POST", "PUT", "PATCH", "DELETE"} or owner_spec.body_text:
        body = safe_json(owner_spec.body_text); body = body if isinstance(body, dict) else {}
        for field in env_csv("ALISX_V9_TRUSTED_FIELDS", ["isAdmin","admin","role","permissions","ownerId","accountId","tenantId","organizationId","isPaid","isVerified","price","amount","balance","status","state","plan"])[:env_int("ALISX_V9_MAX_TRUSTED_FIELD_CHECKS", 36)]:
            val = True if re.search("admin|paid|verified", field, re.I) else "admin" if re.search("role|permission", field, re.I) else 0 if re.search("price|amount|balance", field, re.I) else "active"
            mutated = dict(body); mutated[field] = val; text=json.dumps(mutated, ensure_ascii=False)
            checks.append({"family":"mass_assignment", "actor":owner_actor, "owner_actor":owner_actor, "endpoint_id":ep.id, "method":owner_spec.method, "url":owner_spec.url, "spec":_copy_with(owner_spec, body_text=text, header_update={"Content-Type":"application/json"}, suffix=":mass"), "expected_rule":f"Client must not set trusted field {field}", "severity":"high", "evidence":{"field":field,"value":str(val)}})
        for field, val, ftype in [("amount", "0", "price_amount_tamper"), ("price", "0", "price_amount_tamper"), ("status", "paid", "state_jump"), ("state", "approved", "state_jump")]:
            mutated = dict(body); mutated[field] = 0 if val == "0" else val; text=json.dumps(mutated, ensure_ascii=False)
            checks.append({"family":ftype, "actor":owner_actor, "owner_actor":owner_actor, "endpoint_id":ep.id, "method":owner_spec.method, "url":owner_spec.url, "spec":_copy_with(owner_spec, body_text=text, header_update={"Content-Type":"application/json"}, suffix=":"+ftype), "expected_rule":f"Client must not tamper business field {field}", "severity":"critical", "evidence":{"field":field,"value":val}})
        csrf_names = [k for k in owner_spec.headers if "csrf" in k.lower() or "xsrf" in k.lower()]
        if csrf_names:
            checks.append({"family":"csrf_strip", "actor":owner_actor, "owner_actor":owner_actor, "endpoint_id":ep.id, "method":owner_spec.method, "url":owner_spec.url, "spec":_copy_with(owner_spec, header_update={k: None for k in csrf_names}, suffix=":csrfstrip"), "expected_rule":"State-changing request must not succeed without CSRF token", "severity":"high", "evidence":{"dropped_headers":csrf_names}})
    for override in env_csv("ALISX_V9_METHOD_OVERRIDE_VALUES", ["PUT","PATCH","DELETE"]):
        checks.append({"family":"method_override", "actor":owner_actor, "owner_actor":owner_actor, "endpoint_id":ep.id, "method":owner_spec.method, "url":owner_spec.url, "spec":_copy_with(owner_spec, header_update={"X-HTTP-Method-Override":override}, suffix=":method_override"), "expected_rule":"Method override must not bypass authorization/routing", "severity":"high", "evidence":{"override":override}})
    if "?" in owner_spec.url:
        parsed=urlparse(owner_spec.url); pairs=parse_qsl(parsed.query, keep_blank_values=True)
        if pairs:
            dup=pairs+[(pairs[0][0], env_str("ALISX_V9_HPP_VALUE", "admin"))]
            new_url=urlunparse((parsed.scheme, parsed.netloc, parsed.path, "", urlencode(dup), ""))
            checks.append({"family":"hpp", "actor":owner_actor, "owner_actor":owner_actor, "endpoint_id":ep.id, "method":owner_spec.method, "url":new_url, "spec":_copy_with(owner_spec, url=new_url, suffix=":hpp"), "expected_rule":"Duplicate parameter must not change authorization/business semantics", "severity":"medium", "evidence":{"param":pairs[0][0]}})
    origin=env_str("ALISX_V9_CORS_PROBE_ORIGIN", "https://evil.example")
    checks.append({"family":"credentialed_cors", "actor":owner_actor, "owner_actor":owner_actor, "endpoint_id":ep.id, "method":"OPTIONS", "url":owner_spec.url, "spec":_copy_with(owner_spec, method="OPTIONS", header_update={"Origin":origin,"Access-Control-Request-Method":"GET"}, suffix=":cors"), "expected_rule":"Credentialed CORS must not trust arbitrary Origin", "severity":"medium", "evidence":{"origin":origin}})
    if "graphql" in owner_spec.url.lower() or (owner_spec.body_text and "query" in owner_spec.body_text and "graphql" in (owner_spec.content_type or "").lower()):
        q={"query":"query ALISXIntrospection { __schema { queryType { name } mutationType { name } types { name fields { name } } } }"}
        checks.append({"family":"graphql_introspection", "actor":owner_actor, "owner_actor":owner_actor, "endpoint_id":ep.id, "method":"POST", "url":owner_spec.url, "spec":_copy_with(owner_spec, method="POST", body_text=json.dumps(q), header_update={"Content-Type":"application/json"}, suffix=":gql_intro"), "expected_rule":"GraphQL introspection/schema must not be exposed if forbidden", "severity":"medium", "evidence":{}})
    return checks[:env_int("ALISX_V9_MAX_CHECKS_PER_TARGET", 160)]

def _detect(check: dict[str, Any], owner_resp: ResponseRecord | None, attack: ResponseRecord, corpus_by_actor: dict[str, list[ObjectRef]]) -> tuple[bool, str, str, str]:
    fam=check.get("family"); owner_actor=check.get("owner_actor"); foreign=check.get("foreign_actor")
    owner_values=[r.value for r in corpus_by_actor.get(str(owner_actor), [])]
    foreign_values=[r.value for r in corpus_by_actor.get(str(foreign), [])] if foreign else []
    if fam in {"no_auth_access", "cross_actor_same_resource", "low_role_access"}:
        if _success(owner_resp) and _success(attack) and (private_signal(attack) or _same_body(owner_resp, attack) or _contains_any(attack, owner_values)):
            typ="no_auth_private_access" if fam=="no_auth_access" else "low_role_private_resource_access" if fam=="low_role_access" else "cross_actor_private_resource_access"
            sev="critical" if fam!="low_role_access" else "high"; return True,typ,sev,"Unauthorized actor received owner private resource"
    if fam in {"object_id_swap", "object_id_swap_body"}:
        if _success(attack) and (private_signal(attack) or _contains_any(attack, foreign_values)):
            return True,"broken_object_level_authorization","critical","Object swap returned foreign/private object data"
    if fam=="mass_assignment":
        field=str(check.get("evidence",{}).get("field","")); val=str(check.get("evidence",{}).get("value",""))
        if _success(attack) and _field_value(attack, field, val): return True,"mass_assignment_trusted_field","high",f"Trusted field accepted/reflected: {field}={val}"
    if fam=="price_amount_tamper":
        field=str(check.get("evidence",{}).get("field","")); val=str(check.get("evidence",{}).get("value",""))
        if _success(attack) and _field_value(attack, field, val): return True,"business_logic_price_amount_tamper","critical",f"Price/amount field accepted: {field}={val}"
    if fam=="state_jump":
        field=str(check.get("evidence",{}).get("field","")); val=str(check.get("evidence",{}).get("value",""))
        if _success(attack) and _field_value(attack, field, val): return True,"business_logic_state_jump","critical",f"State field accepted: {field}={val}"
    if fam=="csrf_strip" and _success(attack): return True,"csrf_missing_token_accepted","high","State-changing request succeeded without CSRF token"
    if fam=="graphql_introspection":
        body=attack.body_sample or ""
        if _success(attack) and ("__schema" in body or "queryType" in body or "mutationType" in body): return True,"graphql_schema_exposure","medium","GraphQL introspection returned schema material"
    if fam=="method_override" and owner_resp and (_denied(owner_resp) or owner_resp.status in {404,405}) and _success(attack): return True,"method_override_bypass","high","Method override converted denied/missing endpoint to success"
    if fam=="hpp" and owner_resp and _success(attack) and private_signal(attack) and attack.body_sha256 != owner_resp.body_sha256: return True,"http_parameter_pollution_signal","medium","Duplicate parameter changed private response"
    if fam=="credentialed_cors":
        h={str(k).lower():str(v) for k,v in attack.headers.items()}; acao=h.get("access-control-allow-origin",""); acac=h.get("access-control-allow-credentials",""); origin=check.get("evidence",{}).get("origin","")
        if acac.lower()=="true" and (acao==origin or acao=="*"): return True,"credentialed_cors_origin","medium","Credentialed CORS allowed arbitrary/reflected origin"
    return False,"","",""

def _gate(summary: dict[str, Any], actors_available: list[str], corpus_by_actor: dict[str, list[ObjectRef]], endpoints: list[Endpoint]) -> dict[str, Any]:
    reasons=[]; req_multi=env_bool("ALISX_V9_REQUIRE_MULTI_ACTOR", True)
    if req_multi and "B" not in actors_available: reasons.append("NO_ACCOUNT_B")
    if summary.get("selected_targets",0) < env_int("ALISX_V9_MIN_SELECTED_TARGETS",3): reasons.append("NO_ATTACK_SURFACE")
    body_eps=sum(1 for ep in endpoints if isinstance(ep.metadata,dict) and isinstance(ep.metadata.get("recorded_response"),dict) and ep.metadata["recorded_response"].get("body_sample"))
    if body_eps < env_int("ALISX_V9_MIN_RESPONSE_BODY_ENDPOINTS",2): reasons.append("NO_REAL_RESPONSE_BODIES")
    if len(corpus_by_actor.get("A",[])) < env_int("ALISX_V9_MIN_OBJECT_REFS_A",3): reasons.append("NO_OBJECT_CORPUS_A")
    if req_multi and len(corpus_by_actor.get("B",[])) < env_int("ALISX_V9_MIN_OBJECT_REFS_B",3): reasons.append("NO_OBJECT_CORPUS_B")
    return {"passed":not reasons,"fail_reasons":reasons,"response_body_endpoints":body_eps}

def run_professional_real_matrix_v9(config: Stage2Config) -> dict:
    out=config.output_dir/"professional_real_matrix_v9"; out.mkdir(parents=True, exist_ok=True)
    endpoints=load_captured_workflow_endpoints(config); actors=load_professional_actors(config); actors_available=[a.name for a in actors]; replay=ReplayEngine(config)
    scored=[score_endpoint(ep) for ep in endpoints]; scored.sort(key=lambda x:(-x.score,x.url)); min_score=env_int("ALISX_V9_SELECTOR_MIN_SCORE",75); max_targets=env_int("ALISX_V9_MAX_TARGETS",config.max_endpoints)
    byid={ep.id:ep for ep in endpoints}; selected=[byid[s.endpoint_id] for s in scored if s.score>=min_score and s.role not in {"static","content"}][:max_targets]
    atomic_write_json(out/"target_scores.json", [asdict(s) for s in scored]); atomic_write_json(out/"selected_targets.json", [{"endpoint_id":ep.id,"owner_actor":_owner(ep),"method":ep.method,"url":ep.raw_url,"score":score_endpoint(ep).score,"role":score_endpoint(ep).role,"reasons":score_endpoint(ep).reasons} for ep in selected])
    corpus=[]; corpus_by_actor={}
    seen=set()
    for ep in selected:
        owner=_owner(ep); rec_resp=_recorded_response(ep); rec_spec=_make_spec(ep,_actor_headers(actors,owner),":recorded")
        refs=extract_objects(owner, ep.id, rec_spec.url, rec_resp, env_int("ALISX_V9_MAX_OBJECTS_PER_ENDPOINT",800))
        fake=ResponseRecord(200,{},rec_spec.body_text or "", sha256_bytes((rec_spec.body_text or "").encode()),0,rec_spec.content_type)
        refs += extract_objects(owner, ep.id, rec_spec.url, fake, env_int("ALISX_V9_MAX_OBJECTS_PER_ENDPOINT",800))
        for r in refs:
            key=(r.actor,r.kind,r.value,r.source_endpoint)
            if key not in seen:
                seen.add(key); corpus.append(r); corpus_by_actor.setdefault(owner,[]).append(r)
    atomic_write_json(out/"object_corpus.json", [asdict(r) for r in corpus])
    endpoint_by_sig_actor={(_route_sig(ep),_owner(ep)):ep for ep in selected}
    checks_generated=checks_executed=baselines_executed=transport_errors=0; findings=[]; verified=[]; family_counts={}; finding_counts={}; verify_runs=env_int("ALISX_V9_VERIFY_REPLAY_COUNT",2)
    for ep in selected:
        owner_actor=_owner(ep); owner_headers=_actor_headers(actors,owner_actor)
        if not owner_headers and owner_actor != "NO_AUTH":
            append_jsonl(out/"skipped_targets.jsonl", {"endpoint_id":ep.id,"reason":"missing_owner_actor_headers","owner_actor":owner_actor}); continue
        owner_spec=_make_spec(ep,owner_headers,":owner"); owner_resp=replay.send(owner_spec) if config.mode != "plan_only" else _recorded_response(ep); baselines_executed += 0 if config.mode=="plan_only" else 1
        if owner_resp and owner_resp.error: transport_errors += 1
        append_jsonl(out/"baselines.jsonl", {"endpoint_id":ep.id,"owner_actor":owner_actor,"status":owner_resp.status if owner_resp else None,"error":owner_resp.error if owner_resp else "no_response","url":owner_spec.url})
        for check in _generate_direct_checks(ep,owner_spec,owner_actor,actors,corpus_by_actor,endpoint_by_sig_actor):
            checks_generated += 1; family_counts[check["family"]]=family_counts.get(check["family"],0)+1; append_jsonl(out/"checks.jsonl", {k:v for k,v in check.items() if k!="spec"})
            if config.mode=="plan_only": continue
            if checks_executed >= config.max_total_requests: break
            spec=check["spec"]; attack=replay.send(spec); checks_executed += 1
            if attack.error: transport_errors += 1
            ok,ftype,sev,signal=_detect(check,owner_resp,attack,corpus_by_actor); finding=None
            if ok:
                def pred(o,a,ch=check): return _detect(ch,o,a,corpus_by_actor)[0]
                is_verified=_verify(replay, owner_spec, spec, pred, verify_runs) if env_bool("ALISX_V9_VERIFY_FINDINGS",True) else False
                finding=_finding(ftype,sev,check,owner_resp,attack,is_verified,signal); finding["poc"]=_write_poc_line(spec,config.redact_secrets); findings.append(finding); finding_counts[ftype]=finding_counts.get(ftype,0)+1
                append_jsonl(out/"findings.jsonl", redact(finding) if config.redact_secrets else finding); append_jsonl(config.output_dir/"findings.jsonl", redact(finding) if config.redact_secrets else finding)
                if is_verified: verified.append(finding); append_jsonl(out/"verified_findings.jsonl", redact(finding) if config.redact_secrets else finding)
            append_jsonl(out/"results.jsonl", {"check":{k:v for k,v in check.items() if k!="spec"},"attack_status":attack.status,"attack_error":attack.error,"finding_id":finding.get("id") if finding else None})
    summary={"engine":"ALISX Professional Real Workflow Matrix v9","mode":config.mode,"actors":actors_available,"endpoints_from_capture":len(endpoints),"selected_targets":len(selected),"baseline_executed":baselines_executed,"checks_generated":checks_generated,"checks_executed":checks_executed,"findings":len(findings),"verified_findings":len(verified),"transport_errors":transport_errors,"requests_sent":replay.requests_sent,"object_refs":len(corpus),"object_refs_by_actor":{k:len(v) for k,v in corpus_by_actor.items()},"family_counts":family_counts,"finding_counts":finding_counts,"crash_count":0}
    summary["quality_gate"]=_gate(summary,actors_available,corpus_by_actor,selected); atomic_write_json(out/"summary.json",summary)
    lines=["# ALISX v9 Real Workflow Matrix","","```json",json.dumps(summary,ensure_ascii=False,indent=2),"```",""]
    if verified:
        lines.append("## Verified findings")
        for f in verified[:100]: lines.append(f"- {f['type']} {f['method']} {f['url']} severity={f['severity']}")
    (out/"report.md").write_text("\n".join(lines),encoding="utf-8")
    return summary
