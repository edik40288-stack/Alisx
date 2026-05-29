from __future__ import annotations

import json
import os
import re
from dataclasses import asdict, dataclass, field
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from alisx.core.models import RequestEnvelope
from alisx.core.env_policy import lab_max_power_enabled

JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*\b")
URL_PARAM_NAMES = {"url", "uri", "redirect", "redirect_uri", "callback", "callback_url", "next", "return", "return_url", "webhook", "image", "avatar", "endpoint"}
OAUTH_PARAM_NAMES = {"state", "code", "redirect_uri", "client_id", "scope", "nonce"}
NOSQL_KEYS = {"$ne", "$gt", "$gte", "$lt", "$lte", "$regex", "$where", "$in", "$nin", "$or", "$and"}
DESERIALIZATION_MARKERS = ("__type", "@type", "java.lang", "ysoserial", "pickle", "ObjectDataProvider", "BinaryFormatter", "base64")
CACHE_HEADERS = ("x-forwarded-host", "x-original-url", "x-rewrite-url", "forwarded", "host")
XSS_STORAGE_FIELDS = ("name", "nickname", "displayName", "bio", "slug", "description", "comment", "message", "title")


@dataclass(frozen=True)
class AttackModuleSpec:
    id: str
    name: str
    category: str
    mode: str
    default_enabled: bool
    safety: str
    env_flag: str
    description: str


@dataclass
class CatalogSignal:
    module_id: str
    module_name: str
    category: str
    mode: str
    verdict: str
    priority: int
    reason: str
    safe_to_execute: bool
    env_flag: str
    evidence: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


MODULES: list[AttackModuleSpec] = [
    AttackModuleSpec("race_turbo", "Race Condition (Turbo)", "Concurrency", "active_read_safe", True, "Only duplicates GET/GraphQL read or explicitly safe no-op requests.", "ALISX_MOD_RACE_TURBO", "Concurrent replay detector for idempotency/race signals."),
    AttackModuleSpec("http_smuggling_cl_te", "HTTP Smuggling (CL.TE)", "Protocol", "passive_guided", True, "Not executed through CDP; reports candidate gateways/headers only.", "ALISX_MOD_HTTP_SMUGGLING", "Flags CL/TE-related candidates and proxy chains for manual authorized testing."),
    AttackModuleSpec("graphql_introspection_burst", "GraphQL Introspection Burst", "API Logic", "active_read_safe", True, "Runs only standard GraphQL introspection read query.", "ALISX_MOD_GRAPHQL_INTROSPECTION", "Checks if GraphQL schema is exposed."),
    AttackModuleSpec("nosql_injection_json", "NoSQL Injection (JSON)", "Injection", "passive_guided", True, "Does not inject operator payloads automatically; flags JSON auth/search/filter sinks.", "ALISX_MOD_NOSQL_JSON", "Detects NoSQL-style operator surfaces and vulnerable-looking JSON sinks."),
    AttackModuleSpec("oauth_state_tampering", "OAuth State Tampering", "Auth", "passive_guided", True, "No token/code tampering; detects weak state/redirect surfaces.", "ALISX_MOD_OAUTH_STATE", "Flags OAuth state/redirect/callback flows."),
    AttackModuleSpec("ssrf_dns_rebinding", "SSRF DNS Rebinding", "Infrastructure", "passive_guided", True, "No external callback/rebinding fired automatically.", "ALISX_MOD_SSRF_DNS", "Flags URL-fetch/callback parameters and SSRF-looking endpoints."),
    AttackModuleSpec("mass_assignment_hidden", "Mass Assignment (Hidden)", "Logic", "active_guarded", True, "Runs only guarded inert client-trust probes when mutation policy allows client_trust.", "ALISX_MOD_MASS_ASSIGNMENT", "Hidden field/client-trust mutation checks."),
    AttackModuleSpec("jwt_key_confusion", "JWT Key Confusion", "Crypto", "passive_guided", True, "No forged JWT generated automatically.", "ALISX_MOD_JWT_CONFUSION", "Detects JWT usage and risky algorithm/header assumptions."),
    AttackModuleSpec("hpp_param_pollution", "HPP (Param Pollution)", "Evasion", "active_read_safe", True, "Duplicates existing GET parameter with same value only; no destructive action.", "ALISX_MOD_HPP", "Checks parameter pollution response drift on read endpoints."),
    AttackModuleSpec("type_confusion_json", "Type Confusion (JSON)", "Payload", "passive_guided", True, "No schema-breaking mutation unless explicit safe body policy exists.", "ALISX_MOD_TYPE_CONFUSION", "Flags fields whose type boundaries are interesting."),
    AttackModuleSpec("dependency_confusion", "Dependency Confusion", "Supply Chain", "passive_guided", True, "Static/passive only; no package publication or supply-chain action.", "ALISX_MOD_DEP_CONFUSION", "Flags package manifests and internal-looking package names."),
    AttackModuleSpec("second_order_xss", "Second-Order XSS", "Storage", "passive_guided", True, "No XSS payload stored automatically.", "ALISX_MOD_SECOND_ORDER_XSS", "Flags stored-text fields and later render surfaces."),
    AttackModuleSpec("cache_poisoning", "Cache Poisoning", "Web Cache", "passive_guided", True, "No cache poisoning headers sent automatically.", "ALISX_MOD_CACHE_POISONING", "Flags cache/proxy-sensitive paths and headers."),
    AttackModuleSpec("insecure_deserialization", "Insecure Deserialization", "Remote Code", "passive_guided", True, "No gadget/deserialization payloads sent.", "ALISX_MOD_DESERIALIZATION", "Flags serialized object markers and risky content-types."),
]


def _env_enabled(flag: str, default: bool) -> bool:
    v = os.getenv(flag)
    if v is None:
        return default
    return v.strip().lower() in {"1", "true", "yes", "on"}


def module_specs() -> list[AttackModuleSpec]:
    return list(MODULES)


def _blob(e: RequestEnvelope) -> str:
    return (e.url + "\n" + json.dumps(e.headers, default=str) + "\n" + json.dumps(e.body, default=str) + "\n" + json.dumps(e.response_body, default=str)).lower()


def _body_obj(e: RequestEnvelope) -> Any:
    if isinstance(e.body, str):
        try:
            return json.loads(e.body)
        except Exception:
            return e.body
    return e.body


def _iter_keys(v: Any) -> list[str]:
    out: list[str] = []
    if isinstance(v, dict):
        for k, val in v.items():
            out.append(str(k))
            out.extend(_iter_keys(val))
    elif isinstance(v, list):
        for item in v:
            out.extend(_iter_keys(item))
    return out


def _query_params(url: str) -> list[tuple[str, str]]:
    try:
        return parse_qsl(urlparse(url).query, keep_blank_values=True)
    except Exception:
        return []


def _mk_signal(spec: AttackModuleSpec, e: RequestEnvelope, verdict: str, priority: int, reason: str, *, safe: bool | None = None, evidence: dict[str, Any] | None = None) -> CatalogSignal:
    enabled = _env_enabled(spec.env_flag, spec.default_enabled)
    max_power = lab_max_power_enabled()
    effective_verdict = verdict
    effective_safe = (spec.mode.startswith("active") or spec.mode == "active_guarded") if safe is None else safe
    if enabled and max_power and verdict == "GUIDED_ONLY":
        effective_verdict = "MAX_POWER_EXECUTION_READY"
        effective_safe = True
    return CatalogSignal(
        module_id=spec.id,
        module_name=spec.name,
        category=spec.category,
        mode=spec.mode,
        verdict="DISABLED" if not enabled else effective_verdict,
        priority=priority,
        reason=reason if enabled else f"disabled by {spec.env_flag}",
        safe_to_execute=effective_safe,
        env_flag=spec.env_flag,
        evidence=evidence or {},
    )


def signals_for_request(e: RequestEnvelope) -> list[CatalogSignal]:
    b = _blob(e)
    body = _body_obj(e)
    keys = set(k.lower() for k in _iter_keys(body))
    qps = _query_params(e.url)
    qnames = {k.lower() for k, _ in qps}
    out: list[CatalogSignal] = []
    by_id = {m.id: m for m in MODULES}

    # Race: any high-value read/query or safe-looking idempotent endpoint.
    if e.method.upper() in {"GET", "HEAD"} or ("graphql" in e.url.lower() and "query" in json.dumps(e.body, default=str).lower() and "mutation" not in json.dumps(e.body, default=str).lower()):
        out.append(_mk_signal(by_id["race_turbo"], e, "CANDIDATE", 42, "read-like request can be duplicated concurrently to detect drift/race/idempotency anomalies", evidence={"method": e.method}))

    # HTTP smuggling: passive candidate if proxy-ish or API gateway headers/routes appear.
    if any(h in {k.lower() for k in e.headers} for h in ("transfer-encoding", "content-length", "via", "x-forwarded-for", "x-forwarded-host")) or any(x in b for x in ("gateway", "proxy", "cloudfront", "nginx", "akamai", "cf-ray")):
        out.append(_mk_signal(by_id["http_smuggling_cl_te"], e, "GUIDED_ONLY", 30, "proxy/gateway/header surface seen; CL.TE is not executed automatically", safe=False))

    # GraphQL introspection.
    if "graphql" in e.url.lower():
        out.append(_mk_signal(by_id["graphql_introspection_burst"], e, "CANDIDATE", 65, "GraphQL endpoint captured; introspection read check can verify schema exposure", evidence={"url": e.url}))

    # NoSQL JSON.
    if isinstance(body, (dict, list)) and (keys & {"email", "username", "login", "password", "search", "filter", "where", "query"} or any(k in NOSQL_KEYS for k in keys)):
        out.append(_mk_signal(by_id["nosql_injection_json"], e, "GUIDED_ONLY", 36, "JSON login/search/filter-like sink detected; operator injection not sent automatically", safe=False, evidence={"keys": sorted(list(keys))[:30]}))

    # OAuth.
    if qnames & OAUTH_PARAM_NAMES or any(x in b for x in ("oauth", "openid", "authorize", "redirect_uri", "state", "nonce")):
        out.append(_mk_signal(by_id["oauth_state_tampering"], e, "GUIDED_ONLY", 48, "OAuth/state/redirect parameters observed", safe=False, evidence={"params": sorted(qnames & OAUTH_PARAM_NAMES)}))

    # SSRF.
    if qnames & URL_PARAM_NAMES or keys & URL_PARAM_NAMES or any(x in b for x in ("webhook", "callback", "fetch", "import_url", "avatar_url")):
        out.append(_mk_signal(by_id["ssrf_dns_rebinding"], e, "GUIDED_ONLY", 45, "URL/callback/fetch-like input observed; DNS rebinding not fired automatically", safe=False, evidence={"url_params": sorted(qnames & URL_PARAM_NAMES), "json_keys": sorted(keys & URL_PARAM_NAMES)}))

    # Mass assignment.
    if isinstance(body, dict) and e.method.upper() in {"POST", "PUT", "PATCH"}:
        out.append(_mk_signal(by_id["mass_assignment_hidden"], e, "CANDIDATE", 58, "JSON mutation body can be checked with guarded hidden-field probe if policy allows", evidence={"body_keys": list(body.keys())[:40]}))

    # JWT.
    jwt_found = JWT_RE.findall(json.dumps(e.headers, default=str) + "\n" + json.dumps(e.body, default=str))
    if jwt_found or "jwt" in b or "bearer" in b:
        out.append(_mk_signal(by_id["jwt_key_confusion"], e, "GUIDED_ONLY", 40, "JWT/Bearer auth observed; key confusion is reported as manual cryptographic check", safe=False, evidence={"jwt_seen": bool(jwt_found)}))

    # HPP.
    if e.method.upper() == "GET" and qps:
        out.append(_mk_signal(by_id["hpp_param_pollution"], e, "CANDIDATE", 39, "GET query parameters can be duplicated with same value to detect parser drift", evidence={"params": [k for k, _ in qps][:20]}))

    # Type confusion.
    if isinstance(body, dict) and any(isinstance(v, (str, int, float, bool, list, dict)) for v in body.values()):
        out.append(_mk_signal(by_id["type_confusion_json"], e, "GUIDED_ONLY", 34, "JSON body has typed fields; type confusion mutations are not auto-sent", safe=False, evidence={"body_keys": list(body.keys())[:30]}))

    # Dependency confusion.
    if any(x in e.url.lower() for x in ("package.json", "package-lock", "yarn.lock", "pnpm-lock", "requirements.txt", "pyproject.toml")):
        out.append(_mk_signal(by_id["dependency_confusion"], e, "PASSIVE_SIGNAL", 35, "dependency manifest/lock file route observed", safe=False))

    # Second-order XSS.
    if isinstance(body, dict) and {k.lower() for k in body} & {x.lower() for x in XSS_STORAGE_FIELDS}:
        out.append(_mk_signal(by_id["second_order_xss"], e, "GUIDED_ONLY", 37, "stored text-like field observed; payload storage not automated", safe=False, evidence={"fields": sorted({k for k in body if k.lower() in {x.lower() for x in XSS_STORAGE_FIELDS}})}))

    # Cache poisoning.
    headers_l = {k.lower(): v for k, v in e.headers.items()}
    if e.method.upper() == "GET" and (any(h in headers_l for h in CACHE_HEADERS) or any(x in b for x in ("cache-control", "etag", "cf-cache-status", "x-cache", "akamai"))):
        out.append(_mk_signal(by_id["cache_poisoning"], e, "GUIDED_ONLY", 32, "cache/proxy-related headers seen; poisoning headers are not auto-sent", safe=False))

    # Deserialization.
    ctype = str(e.headers.get("content-type", e.headers.get("Content-Type", ""))).lower()
    if any(x.lower() in b for x in DESERIALIZATION_MARKERS) or any(x in ctype for x in ("x-java-serialized-object", "application/x-python-serialize", "application/octet-stream")):
        out.append(_mk_signal(by_id["insecure_deserialization"], e, "GUIDED_ONLY", 44, "serialized-object marker/content-type observed; exploit payloads are not sent", safe=False))

    return out


def build_hpp_url(url: str) -> str | None:
    p = urlparse(url)
    q = parse_qsl(p.query, keep_blank_values=True)
    if not q:
        return None
    # Duplicate the first parameter with exactly the same value; this is a low-impact parser drift check.
    q2 = q + [q[0]]
    return urlunparse((p.scheme, p.netloc, p.path, p.params, urlencode(q2, doseq=True), p.fragment))


def introspection_body() -> dict[str, Any]:
    return {"query": "query IntrospectionQuery { __schema { queryType { name } mutationType { name } types { name kind } } }"}
