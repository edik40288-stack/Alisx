from __future__ import annotations
from stage2_core.models import ResponseRecord
from .models import ProfessionalCheck
from .corpus import private_signal, safe_json, flatten

SUCCESS = {200,201,202,204}
DENIED = {401,403,404,405}

def success(resp: ResponseRecord | None) -> bool:
    return bool(resp and resp.error is None and resp.status in SUCCESS)

def denied(resp: ResponseRecord | None) -> bool:
    return bool(resp and resp.status in DENIED)

def body_contains(resp: ResponseRecord | None, values: list[str]) -> bool:
    body = resp.body_sample if resp else ""
    return bool(body and any(str(v) and str(v) in body for v in values[:100]))

def same_private_payload(a: ResponseRecord | None, b: ResponseRecord | None) -> bool:
    if not a or not b: return False
    if not success(a) or not success(b): return False
    if not a.body_sha256 or a.body_sha256 != b.body_sha256: return False
    return private_signal(a) or private_signal(b)

def response_field_value(resp: ResponseRecord | None, field: str, value: str) -> bool:
    data = safe_json(resp.body_sample if resp else "")
    if data is None: return False
    flat = flatten(data)
    fname = field.split(".")[-1].lower()
    for k,v in flat.items():
        leaf = k.split(".")[-1].lower()
        if leaf == fname and str(v).lower() == str(value).lower():
            return True
    return False

def response_has_any_field(resp: ResponseRecord | None, fields: list[str]) -> bool:
    data = safe_json(resp.body_sample if resp else "")
    if data is None: return False
    flat = flatten(data)
    leaves = {k.split(".")[-1].lower() for k in flat}
    return any(f.lower() in leaves for f in fields)

def body_changed_with_private_signal(baseline: ResponseRecord | None, attack: ResponseRecord | None) -> bool:
    if not baseline or not attack: return False
    return success(attack) and attack.body_sha256 != baseline.body_sha256 and private_signal(attack)

def detect(check: ProfessionalCheck, baseline: ResponseRecord | None, attack: ResponseRecord | None, foreign_values: list[str]) -> tuple[bool, str, str, str]:
    if not attack:
        return False, "", "", ""
    fam = check.family
    if fam == "no_auth_access":
        if success(attack) and (same_private_payload(baseline, attack) or private_signal(attack)):
            return True, "no_auth_private_access", "critical", "NO_AUTH received successful private/authenticated response"
    if fam == "cross_actor_same_resource":
        if success(attack) and (same_private_payload(baseline, attack) or private_signal(attack)):
            return True, "cross_actor_private_resource_access", "critical", "Different actor received private resource"
    if fam == "low_role_access":
        if success(attack) and (same_private_payload(baseline, attack) or private_signal(attack)):
            return True, "low_role_private_resource_access", "high", "LOW actor received private/high resource"
    if fam in {"object_id_swap", "graphql_object_swap"}:
        if success(attack) and (body_contains(attack, foreign_values) or private_signal(attack)):
            return True, "broken_object_level_authorization", "critical", "Foreign object marker or private payload returned after object swap"
    if fam == "mass_assignment":
        field = str(check.evidence.get("field", "")); val = str(check.evidence.get("value", ""))
        if success(attack) and response_field_value(attack, field, val):
            return True, "mass_assignment_trusted_field", "high", f"Trusted field reflected/accepted: {field}={val}"
    if fam == "price_amount_tamper":
        field = str(check.evidence.get("field", "")); val = str(check.evidence.get("value", ""))
        if success(attack) and response_field_value(attack, field, val):
            return True, "business_logic_price_amount_tamper", "critical", f"Price/amount field accepted: {field}={val}"
    if fam == "state_jump":
        field = str(check.evidence.get("field", "")); val = str(check.evidence.get("value", ""))
        if success(attack) and response_field_value(attack, field, val):
            return True, "business_logic_state_jump", "critical", f"Business state field accepted: {field}={val}"
    if fam == "file_ownership":
        # Header-driven ownership checks are only a finding when the response exposes private file/document material.
        if success(attack) and private_signal(attack) and body_changed_with_private_signal(baseline, attack):
            return True, "file_ownership_client_control", "high", "File ownership-related client override changed private response"
    if fam == "graphql_introspection":
        body = attack.body_sample or ""
        if success(attack) and ("__schema" in body or "queryType" in body or "mutationType" in body or "types" in body):
            return True, "graphql_schema_exposure", "medium", "GraphQL introspection/schema response returned"
    if fam == "method_override":
        if baseline and (denied(baseline) or baseline.status in {404,405}) and success(attack):
            return True, "method_override_bypass", "high", "Baseline denied but override succeeded"
    if fam == "csrf_strip":
        if success(attack) and check.method.upper() in {"POST","PUT","PATCH","DELETE"}:
            return True, "csrf_missing_token_accepted", "high", "State-changing request succeeded without CSRF header"
    if fam == "hpp":
        if baseline and success(attack) and (attack.status != baseline.status or attack.body_sha256 != baseline.body_sha256) and private_signal(attack):
            return True, "http_parameter_pollution_signal", "medium", "Duplicate parameter changed private/sensitive response"
    if fam == "content_type_confusion":
        if baseline and (denied(baseline) or baseline.status in {400,415}) and success(attack):
            return True, "content_type_confusion_bypass", "medium", "Content-Type variant changed denied request into success"
    if fam == "verb_tamper":
        if baseline and (denied(baseline) or baseline.status in {404,405}) and success(attack):
            return True, "http_verb_authorization_bypass", "high", "Alternate HTTP verb turned denial into success"
    if fam == "credentialed_cors":
        h = {str(k).lower(): str(v) for k,v in (attack.headers or {}).items()}
        acao = h.get("access-control-allow-origin", ""); acac = h.get("access-control-allow-credentials", "")
        origin = check.headers.get("Origin", "")
        if acac.lower() == "true" and (acao == origin or acao == "*"):
            return True, "credentialed_cors_origin", "medium", "Credentialed CORS allowed arbitrary/reflected origin"
    if fam == "cache_poison_headers":
        if baseline and success(attack) and (attack.status != baseline.status or attack.body_sha256 != baseline.body_sha256) and private_signal(attack):
            return True, "proxy_cache_header_semantic_change", "medium", "Proxy/cache header changed private response semantics"
    return False, "", "", ""
