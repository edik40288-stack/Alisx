from __future__ import annotations
from stage2_core.models import RequestSpec
from stage2_core.professional.models import ProfessionalCheck
from stage2_core.util import sha256_bytes
from stage2_core.env import env_bool, env_str, env_csv

def _check(family, actor, ep, spec, rule, sev="medium", evidence=None):
    return ProfessionalCheck("v6_"+sha256_bytes((family+actor+ep.id+spec.url+str(spec.headers)).encode())[:16], family, actor, "A", ep.id, spec.method, spec.url, spec.headers, spec.body_text, spec.content_type, rule, sev, evidence or {})

class CredentialedCORS:
    name="credentialed_cors"
    def generate(self, config, endpoint, baseline, actors, corpus, baselines):
        if not env_bool("ALISX_V6_CHECK_CORS", True): return []
        origin=env_str("ALISX_V6_CORS_ORIGIN", "https://evil.example")
        spec=RequestSpec(endpoint.id+":cors", baseline.method, baseline.url, {**baseline.headers,"Origin":origin}, baseline.body, baseline.body_text, baseline.content_type, list(baseline.notes))
        return [_check(self.name, "A", endpoint, spec, "Credentialed CORS must not allow arbitrary origin", "medium", {"origin": origin})]

class CachePoisonHeaders:
    name="cache_poison_headers"
    def generate(self, config, endpoint, baseline, actors, corpus, baselines):
        if not env_bool("ALISX_V6_CHECK_CACHE_HEADERS", True): return []
        out=[]
        for h in env_csv("ALISX_V6_CACHE_HEADER_VALUES", ["X-Forwarded-Host:evil.example", "X-Original-URL:/admin", "X-Rewrite-URL:/admin"]):
            if ":" not in h: continue
            k,v=h.split(":",1)
            spec=RequestSpec(endpoint.id+":cachehdr", baseline.method, baseline.url, {**baseline.headers,k.strip():v.strip()}, baseline.body, baseline.body_text, baseline.content_type, list(baseline.notes))
            out.append(_check(self.name, "A", endpoint, spec, "Proxy/cache rewrite headers must not alter security semantics", "medium", {k.strip(): v.strip()}))
        return out
