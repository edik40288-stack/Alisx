from __future__ import annotations
import json
from urllib.parse import urlparse, parse_qsl, urlencode, urlunparse
from stage2_core.models import RequestSpec
from stage2_core.professional.models import ProfessionalCheck
from stage2_core.professional.request_mutation import mutate_trusted_fields, duplicate_first_query_param, with_headers, with_method
from stage2_core.util import sha256_bytes
from stage2_core.env import env_bool, env_csv, env_int, env_str

def _check(family, actor, ep, spec, rule, sev="high", evidence=None):
    return ProfessionalCheck("v6_"+sha256_bytes((family+actor+ep.id+spec.url+str(spec.body_text)+str(evidence)).encode())[:16], family, actor, "A", ep.id, spec.method, spec.url, spec.headers, spec.body_text, spec.content_type, rule, sev, evidence or {})

class MassAssignment:
    name="mass_assignment"
    def generate(self, config, endpoint, baseline, actors, corpus, baselines):
        if not env_bool("ALISX_V6_CHECK_MASS_ASSIGNMENT", True): return []
        if baseline.method.upper() not in set(env_csv("ALISX_V6_MASS_ASSIGNMENT_METHODS", ["POST","PUT","PATCH"])): return []
        fields=env_csv("ALISX_V6_TRUSTED_FIELDS", ["isAdmin","role","accessLevel","permissions","ownerId","accountId","tenantId","orgId","isPaid","isVerified","price","amount","balance","status","state","plan","subscriptionStatus"])[:env_int("ALISX_V6_MAX_TRUSTED_FIELDS", 24)]
        out=[]
        for field, value, text in mutate_trusted_fields(baseline.body_text, fields):
            spec=RequestSpec(endpoint.id+":mass", baseline.method, baseline.url, {**baseline.headers,"Content-Type":"application/json"}, text.encode(), text, "application/json", list(baseline.notes))
            out.append(_check(self.name, "A", endpoint, spec, f"Client must not set trusted server field {field}", "high", {"field": field, "value": value}))
        return out

class MethodOverride:
    name="method_override"
    def generate(self, config, endpoint, baseline, actors, corpus, baselines):
        if not env_bool("ALISX_V6_CHECK_METHOD_OVERRIDE", True): return []
        out=[]
        for method in env_csv("ALISX_V6_METHOD_OVERRIDE_VALUES", ["POST","PUT","PATCH","DELETE"]):
            spec=with_headers(baseline, {"X-HTTP-Method-Override": method, "X-Method-Override": method})
            out.append(_check(self.name, "A", endpoint, spec, f"Method override must not bypass authz/routing into {method}", "high", {"override": method}))
        return out

class CSRFStrip:
    name="csrf_strip"
    def generate(self, config, endpoint, baseline, actors, corpus, baselines):
        if not env_bool("ALISX_V6_CHECK_CSRF_STRIP", True): return []
        if baseline.method.upper() not in {"POST","PUT","PATCH","DELETE"}: return []
        remove=env_csv("ALISX_V6_CSRF_HEADERS", ["x-csrf-token","x-xsrf-token","csrf-token","x-requested-with"])
        spec=with_headers(baseline, {}, remove)
        return [_check(self.name, "A", endpoint, spec, "State-changing request must not succeed after CSRF headers are removed", "high")]

class HTTPParameterPollution:
    name="hpp"
    def generate(self, config, endpoint, baseline, actors, corpus, baselines):
        if not env_bool("ALISX_V6_CHECK_HPP", True): return []
        url=duplicate_first_query_param(baseline.url, env_str("ALISX_V6_HPP_VALUE", "admin"))
        if not url: return []
        spec=RequestSpec(endpoint.id+":hpp", baseline.method, url, dict(baseline.headers), baseline.body, baseline.body_text, baseline.content_type, list(baseline.notes))
        return [_check(self.name, "A", endpoint, spec, "Duplicate query parameters must not change authorization/business semantics", "medium")]

class ContentTypeConfusion:
    name="content_type_confusion"
    def generate(self, config, endpoint, baseline, actors, corpus, baselines):
        if not env_bool("ALISX_V6_CHECK_CONTENT_TYPE_CONFUSION", True): return []
        if not baseline.body_text: return []
        out=[]
        for ct in env_csv("ALISX_V6_CONTENT_TYPE_VALUES", ["text/plain","application/x-www-form-urlencoded","application/json;charset=utf-8"]):
            spec=with_headers(baseline, {"Content-Type": ct})
            out.append(_check(self.name, "A", endpoint, spec, f"Content-Type confusion must not bypass validation/authz as {ct}", "medium", {"content_type": ct}))
        return out

class VerbTamper:
    name="verb_tamper"
    def generate(self, config, endpoint, baseline, actors, corpus, baselines):
        if not env_bool("ALISX_V6_CHECK_VERB_TAMPER", True): return []
        out=[]
        for method in env_csv("ALISX_V6_VERB_TAMPER_METHODS", ["GET","POST","PUT","PATCH","DELETE","OPTIONS"]):
            if method.upper()==baseline.method.upper(): continue
            spec=with_method(baseline, method)
            out.append(_check(self.name, "A", endpoint, spec, f"Alternate HTTP verb {method} must not bypass method-level authorization", "medium", {"method": method}))
        return out[:env_int("ALISX_V6_MAX_VERB_TAMPERS", 6)]
