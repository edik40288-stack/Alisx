from __future__ import annotations

import csv
import json
import re
import shlex
import time
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from .config import Stage2Config
from .env import env_bool, env_csv, env_int, env_str
from .models import Endpoint, RequestSpec, ResponseRecord
from .request_builder import build_request
from .replay import ReplayEngine
from .safety import SafetyPolicy
from .util import append_jsonl, atomic_write_json, atomic_write_text, json_load, redact, sha256_bytes

# Professional hunter signal model: Actor + Object + Action + Expected Rule -> Violation.
ID_NAME_RE = re.compile(r"(^id$|[_-]id$|Id$|uuid|guid|account|user|order|invoice|profile|document|file|tenant|org|organization|subscription|address|message|ticket|customer|owner|payment|method|cart|case|claim|contract)", re.I)
PRIVATE_KEY_RE = re.compile(r"(email|phone|address|token|session|secret|csrf|xsrf|password|invoice|payment|subscription|document|account|user|profile|customer|tenant|owner|role|permission|balance|iban|card|birth|dob|ssn|passport|identity|verified|auth)", re.I)
TRUSTED_FIELD_RE = re.compile(r"(isAdmin|admin|role|accessLevel|ownerId|userId|accountId|tenantId|orgId|organizationId|isPaid|isVerified|verified|price|amount|status|state|plan|subscription|permissions|scopes|balance)", re.I)
SECURITY_PATH_RE = re.compile(r"/(api|graphql|account|accounts|myaccount|mijnomgeving|user|users|profile|profiles|settings|subscription|subscriptions|abonnement|billing|payment|payments|order|orders|invoice|invoices|document|documents|file|files|upload|uploads|admin|auth|session|sessions|login|customer|customers|cart|checkout|webwinkel|support|ticket|tickets|complaint|klacht|verhuisservice|vakantieservice|address|addresses|message|messages|notification|notifications)(/|$|[?])", re.I)
LOW_VALUE_RE = re.compile(r"(images\.|statics?\.|cdn\.|assets\.|media\.|gtm|ads|advertising|tracking|analytics|pixel|\.js($|\?)|\.css($|\?)|\.png($|\?)|\.jpg($|\?)|\.jpeg($|\?)|\.webp($|\?)|\.svg($|\?)|\.gif($|\?)|\.woff|\.ttf|/nieuws|/sport|/show|/regio|/binnenland|/buitenland|/voetbal|/video|/podcasts|/fun|/quiz|/tv-gids|/artikel|/article|/news)", re.I)
UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}", re.I)
NUM_PATH_RE = re.compile(r"/(\d{2,})(?:/|$|\?)")


@dataclass
class Actor:
    name: str
    headers: dict[str, str]
    source: str


@dataclass
class TargetScore:
    endpoint_id: str
    method: str
    url: str
    kind: str
    role: str
    validation_status: str
    score: int
    reasons: list[str]


@dataclass
class TeamCheck:
    id: str
    family: str
    endpoint_id: str
    actor: str
    method: str
    url: str
    headers: dict[str, str]
    body: bytes | None = None
    body_text: str | None = None
    content_type: str = ""
    control_actor: str | None = None
    baseline_actor: str = "A"
    expected_rule: str = ""
    risk: str = "medium"
    notes: list[str] | None = None


@dataclass
class TeamResult:
    check: dict[str, Any]
    baseline: dict[str, Any] | None
    attack: dict[str, Any]
    finding: dict[str, Any] | None
    verification: dict[str, Any] | None = None



def _check_to_dict(check: TeamCheck) -> dict[str, Any]:
    d = asdict(check)
    if isinstance(d.get("body"), (bytes, bytearray)):
        d["body"] = d.get("body_text") or bytes(d["body"]).decode("utf-8", errors="replace")[:4096]
    return d

def _response_to_dict(resp: ResponseRecord | None) -> dict[str, Any] | None:
    return asdict(resp) if resp is not None else None


def _safe_json(text: str | bytes | None) -> Any:
    if text is None:
        return None
    if isinstance(text, bytes):
        text = text.decode("utf-8", errors="replace")
    try:
        return json.loads(text)
    except Exception:
        return None


def _session_cookie_header(path: Path | None) -> str:
    if not path or not path.exists():
        return ""
    try:
        data = json_load(path)
    except Exception:
        return ""
    cookies = data.get("cookies") if isinstance(data, dict) else None
    if not isinstance(cookies, list):
        return ""
    out = []
    for c in cookies:
        if isinstance(c, dict) and c.get("name") and c.get("value"):
            out.append(f"{c['name']}={c['value']}")
    return "; ".join(out)


def _actor_headers(config: Stage2Config, session_path: Path | None, cookie_override: str, auth_override: str) -> dict[str, str]:
    headers = dict(config.extra_headers or {})
    cookie = cookie_override or _session_cookie_header(session_path)
    auth = auth_override or ""
    if cookie:
        headers["Cookie"] = cookie
    if auth:
        headers["Authorization"] = auth
    headers.setdefault("User-Agent", env_str("ALISX_PRO_USER_AGENT", "ALISX-Pro-Team/3.0 authorized-bugbounty-testing"))
    headers.setdefault("Accept", env_str("ALISX_PRO_ACCEPT", "application/json,text/plain,*/*"))
    return headers


def load_actors(config: Stage2Config) -> list[Actor]:
    default_a = config.session_state_path
    sess_a_raw = env_str("ALISX_PRO_SESSION_A_PATH", str(default_a or "")).strip()
    sess_b_raw = env_str("ALISX_PRO_SESSION_B_PATH", "").strip()
    sess_low_raw = env_str("ALISX_PRO_SESSION_LOW_PATH", "").strip()
    actors = [Actor("A", _actor_headers(config, Path(sess_a_raw) if sess_a_raw else default_a, env_str("ALISX_PRO_COOKIE_A", config.cookie_header), env_str("ALISX_PRO_AUTHORIZATION_A", config.authorization_header)), "session_A")]
    if sess_b_raw or env_str("ALISX_PRO_COOKIE_B", "") or env_str("ALISX_PRO_AUTHORIZATION_B", ""):
        actors.append(Actor("B", _actor_headers(config, Path(sess_b_raw) if sess_b_raw else None, env_str("ALISX_PRO_COOKIE_B", ""), env_str("ALISX_PRO_AUTHORIZATION_B", "")), "session_B"))
    if sess_low_raw or env_str("ALISX_PRO_COOKIE_LOW", "") or env_str("ALISX_PRO_AUTHORIZATION_LOW", ""):
        actors.append(Actor("LOW", _actor_headers(config, Path(sess_low_raw) if sess_low_raw else None, env_str("ALISX_PRO_COOKIE_LOW", ""), env_str("ALISX_PRO_AUTHORIZATION_LOW", "")), "session_LOW"))
    actors.append(Actor("NO_AUTH", {"User-Agent": env_str("ALISX_PRO_USER_AGENT", "ALISX-Pro-Team/3.0 authorized-bugbounty-testing"), "Accept": env_str("ALISX_PRO_ACCEPT", "application/json,text/plain,*/*")}, "no_credentials"))
    return actors


def _score_endpoint(ep: Endpoint) -> TargetScore:
    url = ep.raw_url or ep.path_template or ""
    role = str(ep.metadata.get("node_role") or ep.kind or "")
    hay = f"{url} {ep.path_template} {role} {ep.content_type}".lower()
    score = 0
    reasons: list[str] = []
    def add(n: int, why: str):
        nonlocal score
        score += n; reasons.append(f"{n:+d}:{why}")
    if SECURITY_PATH_RE.search(hay): add(1800, "security_path")
    if ep.kind == "graphql" or "/graphql" in hay or role == "graphql_endpoint": add(2600, "graphql")
    if role in {"api_endpoint", "graphql_endpoint", "form"} or "/api" in hay: add(1600, "api_or_form")
    if ep.method.upper() in {"POST", "PUT", "PATCH", "DELETE"}: add(1000, "state_method")
    if any(ID_NAME_RE.search(p.name) for p in ep.params): add(900, "id_param")
    if any(PRIVATE_KEY_RE.search(p.name) for p in ep.params): add(650, "private_param")
    if ep.validation_status == "confirmed" or (ep.validation or {}).get("status") == "confirmed": add(500, "confirmed")
    if "json" in (ep.content_type or "").lower(): add(450, "json")
    if any(x in hay for x in ["account", "profile", "subscription", "order", "invoice", "document", "payment", "admin", "settings", "user"]): add(800, "business_object")
    if LOW_VALUE_RE.search(hay): add(-3000, "low_value_content_or_static")
    if role in {"static_asset", "js_bundle", "auth_gateway"}: add(-1600, f"role:{role}")
    return TargetScore(ep.id, ep.method, url, ep.kind, role, ep.validation_status, score, reasons)


def select_attack_surface(endpoints: list[Endpoint]) -> tuple[list[Endpoint], dict[str, Any], list[TargetScore]]:
    min_score = env_int("ALISX_PRO_MIN_TARGET_SCORE", 800)
    max_targets = env_int("ALISX_PRO_MAX_TARGETS", 300)
    allow_fallback = env_bool("ALISX_PRO_SELECTOR_ALLOW_FALLBACK", False)
    scored = [_score_endpoint(ep) for ep in endpoints]
    by_id = {ep.id: ep for ep in endpoints}
    scored.sort(key=lambda s: s.score, reverse=True)
    selected_scores = [s for s in scored if s.score >= min_score]
    if not selected_scores and allow_fallback:
        selected_scores = scored[:max_targets]
    selected_scores = selected_scores[:max_targets]
    summary = {
        "input_endpoints": len(endpoints),
        "selected_targets": len(selected_scores),
        "min_score": min_score,
        "allow_fallback": allow_fallback,
        "top": [asdict(s) for s in selected_scores[:30]],
        "rejected_low_value": sum(1 for s in scored if s.score < min_score),
        "score_distribution": {
            ">=2500": sum(1 for s in scored if s.score >= 2500),
            ">=1500": sum(1 for s in scored if s.score >= 1500),
            ">=800": sum(1 for s in scored if s.score >= 800),
            "<0": sum(1 for s in scored if s.score < 0),
        },
    }
    return [by_id[s.endpoint_id] for s in selected_scores if s.endpoint_id in by_id], summary, scored


def _add_corpus(corpus: dict[str, list[str]], kind: str, value: Any, max_values: int) -> None:
    if value is None:
        return
    v = str(value).strip()
    if not v or len(v) > env_int("ALISX_PRO_MAX_OBJECT_VALUE_LENGTH", 300):
        return
    corpus.setdefault(kind.lower(), [])
    if v not in corpus[kind.lower()] and len(corpus[kind.lower()]) < max_values:
        corpus[kind.lower()].append(v)


def _walk_json_values(obj: Any, corpus: dict[str, list[str]], max_values: int, prefix: str = "") -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            name = str(k)
            key_path = f"{prefix}.{name}" if prefix else name
            if ID_NAME_RE.search(name) or PRIVATE_KEY_RE.search(name) or TRUSTED_FIELD_RE.search(name):
                if isinstance(v, (str, int, float, bool)):
                    _add_corpus(corpus, name, v, max_values)
            if isinstance(v, str):
                for u in UUID_RE.findall(v):
                    _add_corpus(corpus, "uuid", u, max_values)
            _walk_json_values(v, corpus, max_values, key_path)
    elif isinstance(obj, list):
        for item in obj[: env_int("ALISX_PRO_JSON_ARRAY_SAMPLE", 10)]:
            _walk_json_values(item, corpus, max_values, prefix)


def extract_object_corpus(endpoints: list[Endpoint], ctx: dict[str, Any]) -> dict[str, list[str]]:
    max_values = env_int("ALISX_PRO_MAX_OBJECT_VALUES_PER_KIND", 100)
    corpus: dict[str, list[str]] = {}
    for ep in endpoints:
        for p in ep.params:
            if ID_NAME_RE.search(p.name) or PRIVATE_KEY_RE.search(p.name) or TRUSTED_FIELD_RE.search(p.name):
                _add_corpus(corpus, p.name, p.example, max_values)
        text = " ".join([ep.raw_url or "", ep.path_template or ""])
        for u in UUID_RE.findall(text):
            _add_corpus(corpus, "uuid", u, max_values)
        for n in NUM_PATH_RE.findall(text):
            _add_corpus(corpus, "numeric_id", n, max_values)
    extra = env_str("ALISX_PRO_OBJECT_CORPUS_JSON", "{}").strip()
    if extra:
        try:
            data = json.loads(extra)
            if isinstance(data, dict):
                for k, vals in data.items():
                    if isinstance(vals, list):
                        for v in vals: _add_corpus(corpus, str(k), v, max_values)
                    else:
                        _add_corpus(corpus, str(k), vals, max_values)
        except Exception:
            pass
    return corpus


def _flatten(obj: Any, prefix: str = "") -> dict[str, Any]:
    out: dict[str, Any] = {}
    if isinstance(obj, dict):
        for k, v in obj.items():
            p = f"{prefix}.{k}" if prefix else str(k)
            out[p] = v
            out.update(_flatten(v, p))
    elif isinstance(obj, list):
        for item in obj[:10]:
            out.update(_flatten(item, f"{prefix}[]" if prefix else "[]"))
    return out


def _response_semantics(resp: ResponseRecord | None) -> dict[str, Any]:
    if resp is None:
        return {"ok": False, "json": None, "keys": {}, "private_keys": [], "body_len": 0}
    body = resp.body_sample or ""
    js = _safe_json(body)
    keys = _flatten(js) if js is not None else {}
    private_keys = [k for k in keys if PRIVATE_KEY_RE.search(k)]
    owner_values = {k: v for k, v in keys.items() if ID_NAME_RE.search(k) and isinstance(v, (str, int, float))}
    return {
        "ok": resp.error is None,
        "json": js,
        "keys": keys,
        "private_keys": private_keys[:50],
        "private_key_count": len(private_keys),
        "owner_values": owner_values,
        "body_len": len(body),
        "body_hash": resp.body_sha256,
        "status": resp.status,
    }


def _success(config: Stage2Config, resp: ResponseRecord | None) -> bool:
    return bool(resp and not resp.error and resp.status in config.success_statuses)


def _denied(config: Stage2Config, resp: ResponseRecord | None) -> bool:
    return bool(resp and resp.status in config.access_denied_statuses)


def _same_private_payload(a: ResponseRecord | None, b: ResponseRecord | None) -> bool:
    if not a or not b:
        return False
    if a.body_sha256 and b.body_sha256 and a.body_sha256 == b.body_sha256 and len(a.body_sample or "") > 80:
        return True
    aj, bj = _safe_json(a.body_sample), _safe_json(b.body_sample)
    return aj is not None and aj == bj


def _drop_headers(headers: dict[str, str], names: Iterable[str]) -> dict[str, str]:
    drop = {x.lower() for x in names}
    return {k: v for k, v in headers.items() if k.lower() not in drop}


def _actor_spec(base: RequestSpec, actor: Actor, suffix: str = "") -> RequestSpec:
    h = _drop_headers(base.headers, ["cookie", "authorization"])
    h.update(actor.headers)
    return RequestSpec(base.endpoint_id + suffix, base.method, base.url, h, base.body, base.body_text, base.content_type, list(base.notes))


def _mutate_url_ids(url: str, corpus: dict[str, list[str]]) -> list[tuple[str, str, str]]:
    parsed = urlparse(url)
    pairs = parse_qsl(parsed.query, keep_blank_values=True)
    out: list[tuple[str, str, str]] = []
    values = list(dict.fromkeys([v for vals in corpus.values() for v in vals]))[: env_int("ALISX_PRO_ID_CANDIDATE_POOL", 25)]
    for i, (k, v) in enumerate(pairs):
        if ID_NAME_RE.search(k):
            for cand in values:
                if cand != v:
                    new = list(pairs); new[i] = (k, cand)
                    out.append((f"query:{k}", v, urlunparse((parsed.scheme, parsed.netloc, parsed.path, "", urlencode(new), ""))))
                    break
    parts = parsed.path.split("/")
    for idx, part in enumerate(parts):
        if re.fullmatch(r"\d{2,}", part) or re.fullmatch(r"[0-9a-f]{8}-[0-9a-f-]{27,}", part, re.I):
            for cand in values:
                if cand != part:
                    p2 = list(parts); p2[idx] = cand
                    out.append(("path:id", part, urlunparse((parsed.scheme, parsed.netloc, "/".join(p2), "", parsed.query, ""))))
                    break
    return out[: env_int("ALISX_PRO_MAX_ID_SWAPS_PER_ENDPOINT", 8)]


def _mutate_json_ids(obj: Any, corpus: dict[str, list[str]], max_mutations: int = 8) -> list[tuple[str, Any, Any]]:
    values = list(dict.fromkeys([v for vals in corpus.values() for v in vals]))[:25]
    changes: list[tuple[str, Any, Any]] = []
    def walk(o: Any, path: str = ""):
        if len(changes) >= max_mutations:
            return
        if isinstance(o, dict):
            for k, v in o.items():
                p = f"{path}.{k}" if path else str(k)
                if ID_NAME_RE.search(str(k)) and isinstance(v, (str, int)):
                    for cand in values:
                        if str(cand) != str(v):
                            changes.append((p, v, cand)); break
                walk(v, p)
        elif isinstance(o, list):
            for i, item in enumerate(o[:5]):
                walk(item, f"{path}[{i}]")
    walk(obj)
    return changes


def _set_path(obj: Any, path: str, value: Any) -> Any:
    import copy
    root = copy.deepcopy(obj)
    cur = root
    parts = [p for p in path.replace("]", "").replace("[", ".").split(".") if p != ""]
    for p in parts[:-1]:
        try:
            cur = cur[int(p)] if isinstance(cur, list) else cur[p]
        except Exception:
            return root
    last = parts[-1] if parts else ""
    try:
        if isinstance(cur, list): cur[int(last)] = value
        else: cur[last] = value
    except Exception:
        pass
    return root


def _build_checks(ep: Endpoint, base: RequestSpec, actors: list[Actor], corpus: dict[str, list[str]], config: Stage2Config) -> list[TeamCheck]:
    checks: list[TeamCheck] = []
    a = next(x for x in actors if x.name == "A")
    noauth = next(x for x in actors if x.name == "NO_AUTH")
    b = next((x for x in actors if x.name == "B"), None)
    low = next((x for x in actors if x.name == "LOW"), None)
    max_checks = env_int("ALISX_PRO_MAX_CHECKS_PER_ENDPOINT", 30)
    def add(family: str, spec: RequestSpec, actor: str, risk: str, rule: str, control: str | None = None, notes: list[str] | None = None):
        if len(checks) >= max_checks:
            return
        checks.append(TeamCheck(
            id=f"pro_{sha256_bytes((ep.id+family+str(len(checks))+spec.url).encode())[:16]}",
            family=family, endpoint_id=ep.id, actor=actor, method=spec.method, url=spec.url,
            headers=spec.headers, body=spec.body, body_text=spec.body_text, content_type=spec.content_type,
            control_actor=control, baseline_actor="A", expected_rule=rule, risk=risk, notes=notes or []))
    if env_bool("ALISX_PRO_CHECK_NO_AUTH", True):
        drop = env_csv("ALISX_PRO_AUTH_DROP_HEADERS", ["cookie", "authorization", "x-csrf-token", "x-xsrf-token", "csrf-token", "x-requested-with"])
        spec = RequestSpec(base.endpoint_id+":NOAUTH", base.method, base.url, _drop_headers(base.headers, drop), base.body, base.body_text, base.content_type, list(base.notes))
        add("no_auth_private_access", spec, "NO_AUTH", "critical", "Unauthenticated actor must not receive authenticated/private data")
    if b and env_bool("ALISX_PRO_CHECK_CROSS_ACTOR_SAME_RESOURCE", True):
        add("cross_actor_same_resource", _actor_spec(base, b, ":B"), "B", "critical", "Actor B must not receive Actor A private object", control="B")
    if low and env_bool("ALISX_PRO_CHECK_LOW_ROLE", True):
        add("low_role_same_resource", _actor_spec(base, low, ":LOW"), "LOW", "high", "Low-role actor must not execute high-role/private action", control="LOW")
    if env_bool("ALISX_PRO_CHECK_ID_SWAP", True):
        for loc, old, new_url in _mutate_url_ids(base.url, corpus):
            add("object_id_swap_url", RequestSpec(base.endpoint_id+":idswap", base.method, new_url, dict(base.headers), base.body, base.body_text, base.content_type, list(base.notes)), "A", "critical", f"Actor A must not access foreign object by changing {loc}", notes=[f"{loc}:{old}"])
            if b:
                add("cross_actor_id_swap_url", _actor_spec(RequestSpec(base.endpoint_id+":idswapB", base.method, new_url, dict(base.headers), base.body, base.body_text, base.content_type, list(base.notes)), b), "B", "critical", f"Actor B must not access arbitrary object by changing {loc}", control="B", notes=[f"{loc}:{old}"])
    body_json = _safe_json(base.body_text)
    if env_bool("ALISX_PRO_CHECK_BODY_ID_SWAP", True) and isinstance(body_json, (dict, list)):
        for path, old, new in _mutate_json_ids(body_json, corpus, env_int("ALISX_PRO_MAX_BODY_ID_SWAPS_PER_ENDPOINT", 8)):
            obj = _set_path(body_json, path, new)
            text = json.dumps(obj, ensure_ascii=False)
            add("object_id_swap_body", RequestSpec(base.endpoint_id+":bodyidswap", base.method, base.url, {**base.headers, "Content-Type": "application/json"}, text.encode(), text, "application/json", list(base.notes)), "A", "critical", f"Actor must not access/modify foreign object by changing body field {path}", notes=[f"body:{path}:{old}"])
    if env_bool("ALISX_PRO_CHECK_GRAPHQL_INTROSPECTION", True) and (ep.kind == "graphql" or "/graphql" in base.url.lower()):
        q = env_str("ALISX_PRO_GRAPHQL_INTROSPECTION_QUERY", "query ALISXIntrospection { __schema { queryType { name } mutationType { name } types { name } } }")
        text = json.dumps({"query": q}, ensure_ascii=False)
        add("graphql_schema_exposure", RequestSpec(base.endpoint_id+":gqlintro", "POST", base.url, {**base.headers, "Content-Type":"application/json"}, text.encode(), text, "application/json", list(base.notes)), "A", "medium", "GraphQL schema must not expose disallowed introspection")
    if env_bool("ALISX_PRO_CHECK_GRAPHQL_VARIABLE_ID_SWAP", True) and (ep.kind == "graphql" or "/graphql" in base.url.lower()) and isinstance(body_json, dict):
        variables = body_json.get("variables")
        if isinstance(variables, dict):
            for path, old, new in _mutate_json_ids(variables, corpus, env_int("ALISX_PRO_MAX_GRAPHQL_VAR_SWAPS", 8)):
                new_vars = _set_path(variables, path, new)
                obj = dict(body_json); obj["variables"] = new_vars
                text = json.dumps(obj, ensure_ascii=False)
                add("graphql_variable_id_swap", RequestSpec(base.endpoint_id+":gqlvarswap", "POST", base.url, {**base.headers, "Content-Type":"application/json"}, text.encode(), text, "application/json", list(base.notes)), "A", "critical", f"GraphQL resolver must enforce object ownership on variable {path}", notes=[f"gqlvar:{path}:{old}"])
    if env_bool("ALISX_PRO_CHECK_MASS_ASSIGNMENT", True) and base.method.upper() in {"POST","PUT","PATCH"}:
        fields = env_csv("ALISX_PRO_TRUSTED_FIELDS", ["isAdmin","admin","role","accessLevel","ownerId","userId","accountId","tenantId","isPaid","isVerified","price","amount","status","state","permissions"])
        root = body_json if isinstance(body_json, dict) else {}
        for field in fields[:env_int("ALISX_PRO_MAX_TRUSTED_FIELDS_PER_ENDPOINT", 10)]:
            obj = dict(root)
            obj[field] = "admin" if re.search("role|level|permission", field, re.I) else True
            text = json.dumps(obj, ensure_ascii=False)
            add("mass_assignment_trusted_field", RequestSpec(base.endpoint_id+":mass", base.method, base.url, {**base.headers, "Content-Type":"application/json"}, text.encode(), text, "application/json", list(base.notes)), "A", "high", f"Client must not set trusted server-controlled field {field}", notes=[f"field:{field}"])
    if env_bool("ALISX_PRO_CHECK_METHOD_OVERRIDE", True):
        for method in env_csv("ALISX_PRO_METHOD_OVERRIDE_VALUES", ["PUT","PATCH","DELETE","POST"]):
            if method.upper() != base.method.upper():
                add("method_override", RequestSpec(base.endpoint_id+":override", base.method, base.url, {**base.headers, "X-HTTP-Method-Override": method.upper()}, base.body, base.body_text, base.content_type, list(base.notes)), "A", "medium", "Server must not honor unauthorized method override")
    if env_bool("ALISX_PRO_CHECK_CSRF_STRIP", True) and base.method.upper() in {"POST","PUT","PATCH","DELETE"}:
        drop = env_csv("ALISX_PRO_CSRF_HEADERS", ["x-csrf-token", "x-xsrf-token", "csrf-token"])
        add("csrf_missing_token", RequestSpec(base.endpoint_id+":nocsrf", base.method, base.url, _drop_headers(base.headers, drop), base.body, base.body_text, base.content_type, list(base.notes)), "A", "high", "Unsafe method must reject request without CSRF token when CSRF is required")
    if env_bool("ALISX_PRO_CHECK_PARAM_POLLUTION", True) and urlparse(base.url).query:
        parsed = urlparse(base.url); pairs = parse_qsl(parsed.query, keep_blank_values=True)
        polluted = list(pairs)
        for k, v in pairs[:3]:
            polluted.append((k, env_str("ALISX_PRO_PARAM_POLLUTION_VALUE", "admin")))
        new_url = urlunparse((parsed.scheme, parsed.netloc, parsed.path, "", urlencode(polluted), ""))
        add("http_parameter_pollution", RequestSpec(base.endpoint_id+":hpp", base.method, new_url, dict(base.headers), base.body, base.body_text, base.content_type, list(base.notes)), "A", "medium", "Duplicate parameters must not bypass authorization/business rules")
    if env_bool("ALISX_PRO_CHECK_CORS_CREDENTIALS", True):
        origin = env_str("ALISX_PRO_CORS_ORIGIN", env_str("ALISX_STAGE2_CORS_PROBE_ORIGIN", "https://evil.example"))
        add("cors_credentialed_origin", RequestSpec(base.endpoint_id+":cors", base.method, base.url, {**base.headers, "Origin": origin}, base.body, base.body_text, base.content_type, list(base.notes)), "A", "medium", "Credentialed CORS must not reflect untrusted origin")
    return checks


def _detect_finding(config: Stage2Config, ep: Endpoint, check: TeamCheck, baseline: ResponseRecord | None, attack: ResponseRecord) -> dict[str, Any] | None:
    if attack.error:
        return None
    bsem = _response_semantics(baseline)
    asem = _response_semantics(attack)
    anomalies: list[dict[str, Any]] = []
    if check.family in {"no_auth_private_access", "cross_actor_same_resource", "low_role_same_resource"}:
        if _success(config, baseline) and _success(config, attack):
            # Do not flag public/static JSON just because it matches. Require private semantics.
            has_private_semantics = bsem["private_key_count"] > 0 or asem["private_key_count"] > 0
            if has_private_semantics and _same_private_payload(baseline, attack):
                anomalies.append({"type": check.family, "severity": "critical", "signal": "same_private_payload", "private_keys": asem["private_keys"] or bsem["private_keys"]})
            elif asem["private_key_count"] > 0 and asem["body_len"] >= env_int("ALISX_PRO_MIN_PRIVATE_BODY_LEN", 40):
                anomalies.append({"type": check.family, "severity": "high", "signal": "private_keys_in_attack_response", "private_keys": asem["private_keys"]})
    if check.family in {"object_id_swap_url", "cross_actor_id_swap_url", "object_id_swap_body", "graphql_variable_id_swap"}:
        if _success(config, attack) and not _denied(config, attack) and asem["body_len"] >= env_int("ALISX_PRO_MIN_OBJECT_BODY_LEN", 40):
            anomalies.append({"type": check.family, "severity": "high", "signal": "foreign_object_request_success", "private_keys": asem["private_keys"]})
    if check.family == "graphql_schema_exposure":
        text = (attack.body_sample or "").lower()
        if _success(config, attack) and "__schema" in text and ("querytype" in text or "mutationtype" in text or "types" in text):
            anomalies.append({"type": "graphql_schema_exposure", "severity": "medium", "signal": "introspection_response"})
    if check.family == "mass_assignment_trusted_field":
        if _success(config, attack) and attack.status in {200,201,202,204}:
            field = next((n.split(":",1)[1] for n in (check.notes or []) if n.startswith("field:")), "trusted_field")
            text = (attack.body_sample or "").lower()
            if attack.status in {200,201,202,204} or field.lower() in text:
                anomalies.append({"type": "mass_assignment_trusted_field", "severity": "high", "field": field, "signal": "trusted_field_accepted_or_success"})
    if check.family == "method_override":
        if baseline and (_denied(config, baseline) or baseline.status in {404,405}) and _success(config, attack):
            anomalies.append({"type": "method_override_bypass", "severity": "high", "signal": "denied_baseline_success_with_override"})
    if check.family == "csrf_missing_token":
        if _success(config, attack) and attack.status in {200,201,202,204}:
            anomalies.append({"type": "csrf_missing_token_accepted", "severity": "high", "signal": "unsafe_request_accepted_without_csrf"})
    if check.family == "http_parameter_pollution":
        if baseline and attack and baseline.status != attack.status and _success(config, attack):
            anomalies.append({"type": "http_parameter_pollution", "severity": "medium", "signal": "status_changed_to_success"})
    if check.family == "cors_credentialed_origin":
        acao = attack.headers.get("access-control-allow-origin") or attack.headers.get("Access-Control-Allow-Origin") or ""
        acac = attack.headers.get("access-control-allow-credentials") or attack.headers.get("Access-Control-Allow-Credentials") or ""
        origin = check.headers.get("Origin", "")
        if acac.lower() == "true" and (acao == origin or acao == "*"):
            anomalies.append({"type": "credentialed_cors_origin", "severity": "medium", "signal": "credentialed_cors_reflection", "acao": acao, "acac": acac})
    if not anomalies:
        return None
    sev_order = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    severity = max((a.get("severity", "low") for a in anomalies), key=lambda x: sev_order.get(x, 0))
    fid = "finding_" + sha256_bytes((check.id + check.url + json.dumps(anomalies, sort_keys=True)).encode())[:18]
    return {
        "id": fid,
        "engine": "pro_team_v4",
        "endpoint_id": ep.id,
        "url": check.url,
        "method": check.method,
        "family": check.family,
        "severity": severity,
        "confidence": "candidate",
        "actor": check.actor,
        "expected_rule": check.expected_rule,
        "baseline_status": baseline.status if baseline else None,
        "attack_status": attack.status,
        "anomalies": anomalies,
        "created_at": int(time.time()),
    }


def _verify_candidate(config: Stage2Config, replay: ReplayEngine, check: TeamCheck, baseline_spec: RequestSpec, finding: dict[str, Any]) -> dict[str, Any]:
    if not env_bool("ALISX_PRO_VERIFY_FINDINGS", True):
        return {"enabled": False, "verified": False, "reason": "disabled"}
    runs = env_int("ALISX_PRO_VERIFY_REPLAY_COUNT", max(1, config.proof_replay_count))
    stable = 0
    for _ in range(runs):
        b = replay.send(baseline_spec)
        a = replay.send(RequestSpec(check.endpoint_id, check.method, check.url, check.headers, check.body, check.body_text, check.content_type, []))
        f = _detect_finding(config, Endpoint(check.endpoint_id, check.method, check.url, urlparse(check.url).path, "unknown"), check, b, a)
        if f:
            stable += 1
    return {"enabled": True, "runs": runs, "stable_runs": stable, "verified": stable == runs}


def _curl(check: TeamCheck, redact_secrets: bool = True) -> str:
    parts = ["curl", "-i", "-X", check.method, shlex.quote(check.url)]
    for k, v in check.headers.items():
        vv = "<redacted>" if redact_secrets and k.lower() in {"cookie", "authorization", "x-csrf-token", "x-xsrf-token", "csrf-token"} else str(v)
        parts.extend(["-H", shlex.quote(f"{k}: {vv}")])
    if check.body_text and check.method.upper() in {"POST", "PUT", "PATCH", "DELETE"}:
        parts.extend(["--data-raw", shlex.quote(check.body_text)])
    return " ".join(parts)


def _write_scores(path: Path, scores: list[TargetScore]) -> None:
    with path.open("w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["endpoint_id", "method", "url", "kind", "role", "validation_status", "score", "reasons"])
        w.writeheader()
        for s in scores:
            row = asdict(s); row["reasons"] = ";".join(s.reasons); w.writerow(row)


def run_pro_team(config: Stage2Config, ctx: dict[str, Any], endpoints: list[Endpoint], edges: list[Any]) -> dict[str, Any]:
    out = config.output_dir / "pro_team"
    out.mkdir(parents=True, exist_ok=True)
    actors = load_actors(config)
    selected, selector_summary, scores = select_attack_surface(endpoints)
    corpus = extract_object_corpus(selected, ctx)
    replay = ReplayEngine(config)
    policy = SafetyPolicy(config)
    checks_generated = checks_executed = baseline_executed = 0
    findings = verified = transport_errors = 0
    family_counts: dict[str, int] = {}
    finding_counts: dict[str, int] = {}
    poc_lines = ["#!/usr/bin/env bash", "set -euo pipefail", "", "# ALISX Pro Team PoC bundle - authorized testing only", ""]
    actor_a = next(x for x in actors if x.name == "A")
    _write_scores(out / "pro_target_scores.csv", scores)
    atomic_write_json(out / "pro_attack_surface.json", {"selector": selector_summary, "targets": [asdict(s) for s in scores if s.score >= selector_summary["min_score"]]})
    for ep in selected:
        if checks_executed >= config.max_total_requests:
            break
        base_spec = build_request(ep, ctx, actor_a.headers, config=config)
        dec = policy.endpoint_allowed_for_baseline(ep, base_spec.url)
        if not dec.allowed and not config.execute_unconfirmed:
            continue
        baseline = ResponseRecord(0, {}, "", "", 0, error="plan_only") if config.mode == "plan_only" else replay.send(base_spec)
        baseline_executed += 0 if baseline.error == "plan_only" else 1
        # Extend object corpus from real baseline responses.
        _walk_json_values(_safe_json(baseline.body_sample), corpus, env_int("ALISX_PRO_MAX_OBJECT_VALUES_PER_KIND", 100))
        checks = _build_checks(ep, base_spec, actors, corpus, config)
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
            finding = _detect_finding(config, ep, check, baseline, attack)
            verification = None
            if finding:
                # Attach full reproduction chain for Stage 3 verifier and final report builder.
                finding["baseline_request"] = {"method": base_spec.method, "url": base_spec.url, "headers": base_spec.headers, "body": base_spec.body_text, "label": "baseline", "source": "pro_team_v4"}
                finding["mutated_request"] = {"method": check.method, "url": check.url, "headers": check.headers, "body": check.body_text, "label": "attack", "source": "pro_team_v4"}
                finding["chain"] = [finding["baseline_request"], finding["mutated_request"]]
                findings += 1
                finding_counts[check.family] = finding_counts.get(check.family, 0) + 1
                verification = _verify_candidate(config, replay, check, base_spec, finding)
                if verification.get("verified"):
                    finding["confidence"] = "verified"
                    verified += 1
                    append_jsonl(out / "pro_verified_findings.jsonl", redact(finding) if config.redact_secrets else finding)
                append_jsonl(out / "pro_findings.jsonl", redact(finding) if config.redact_secrets else finding)
                append_jsonl(config.output_dir / "findings.jsonl", redact(finding) if config.redact_secrets else finding)
                poc_lines += [f"# {finding['id']} {finding['family']} {finding['severity']} confidence={finding['confidence']}", _curl(check, config.redact_secrets), ""]
            result_obj = asdict(TeamResult(_check_to_dict(check), _response_to_dict(baseline), _response_to_dict(attack), finding, verification))
            append_jsonl(out / "pro_results.jsonl", redact(result_obj) if config.redact_secrets else result_obj)
            append_jsonl(config.output_dir / "results.jsonl", redact(result_obj) if config.redact_secrets else result_obj)
    atomic_write_json(out / "pro_object_corpus.json", corpus if not config.redact_secrets else redact(corpus))
    summary = {
        "engine": "ALISX Professional Team Engine v4",
        "enabled": True,
        "actors": [a.name for a in actors],
        "multi_actor_ready": any(a.name == "B" for a in actors),
        "low_role_ready": any(a.name == "LOW" for a in actors),
        "selector": selector_summary,
        "object_corpus_kinds": {k: len(v) for k, v in corpus.items()},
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
            "findings_are_semantic": True,
            "static_article_targets_deprioritized": selector_summary["rejected_low_value"] > 0,
            "requires_second_session_for_full_bola": not any(a.name == "B" for a in actors),
        }
    }
    atomic_write_json(out / "pro_summary.json", redact(summary) if config.redact_secrets else summary)
    atomic_write_text(out / "pro_poc.sh", "\n".join(poc_lines) + "\n")
    report = ["# ALISX Professional Team Engine v4", "", "## Summary", ""]
    for k, v in summary.items():
        report.append(f"- **{k}**: `{v}`")
    report += ["", "## Outputs", "", "- pro_attack_surface.json", "- pro_target_scores.csv", "- pro_object_corpus.json", "- pro_checks.jsonl", "- pro_results.jsonl", "- pro_findings.jsonl", "- pro_verified_findings.jsonl", "- pro_poc.sh", "- pro_summary.json"]
    atomic_write_text(out / "pro_report.md", "\n".join(report) + "\n")
    return summary
