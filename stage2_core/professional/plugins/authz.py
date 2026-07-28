from __future__ import annotations
from stage2_core.models import Endpoint, RequestSpec, ResponseRecord
from stage2_core.config import Stage2Config
from stage2_core.professional.models import ActorProfile, ObjectRef, ProfessionalCheck
from stage2_core.professional.request_mutation import drop_auth, set_actor_headers, replace_url_values, mutate_json_id_values
from stage2_core.util import sha256_bytes
from stage2_core.env import env_bool, env_int
from stage2_core.professional.corpus import values_by_actor

def _check(family, actor, ep, spec, rule, sev="critical", evidence=None):
    return ProfessionalCheck("v6_"+sha256_bytes((family+actor+ep.id+spec.url+str(spec.body_text)).encode())[:16], family, actor, "A", ep.id, spec.method, spec.url, spec.headers, spec.body_text, spec.content_type, rule, sev, evidence or {})

class NoAuthAccess:
    name="no_auth_access"
    def generate(self, config, endpoint, baseline, actors, corpus, baselines):
        if not env_bool("ALISX_V6_CHECK_NO_AUTH", True): return []
        spec = RequestSpec(endpoint.id+":noauth", baseline.method, baseline.url, drop_auth(baseline.headers), baseline.body, baseline.body_text, baseline.content_type, list(baseline.notes))
        return [_check(self.name, "NO_AUTH", endpoint, spec, "Unauthenticated actor must not access private/authenticated resource")]

class CrossActorSameResource:
    name="cross_actor_same_resource"
    def generate(self, config, endpoint, baseline, actors, corpus, baselines):
        if not env_bool("ALISX_V6_CHECK_CROSS_ACTOR", True): return []
        out=[]
        for actor in actors:
            if actor.name in {"A", "NO_AUTH"}: continue
            spec=set_actor_headers(baseline, actor.headers)
            out.append(_check(self.name, actor.name, endpoint, spec, f"Actor {actor.name} must not access Actor A resource"))
        return out

class ObjectIdSwap:
    name="object_id_swap"
    def generate(self, config, endpoint, baseline, actors, corpus, baselines):
        if not env_bool("ALISX_V6_CHECK_OBJECT_ID_SWAP", True): return []
        out=[]; max_swaps=env_int("ALISX_V6_MAX_ID_SWAPS_PER_ENDPOINT", 20)
        for foreign in [a for a in actors if a.name not in {"A", "NO_AUTH"}]:
            vals=values_by_actor(corpus, foreign.name)[:max_swaps]
            for loc, old, new_url in replace_url_values(baseline.url, vals, max_swaps):
                spec=RequestSpec(endpoint.id+":idswapurl", baseline.method, new_url, dict(baseline.headers), baseline.body, baseline.body_text, baseline.content_type, list(baseline.notes))
                out.append(_check(self.name, "A", endpoint, spec, f"Actor A must not access {foreign.name} object by changing {loc}", "critical", {"foreign_actor": foreign.name, "old": old, "location": loc}))
            for path, old, new, text in mutate_json_id_values(baseline.body_text, vals, max_swaps):
                spec=RequestSpec(endpoint.id+":idswapbody", baseline.method, baseline.url, {**baseline.headers,"Content-Type":"application/json"}, text.encode(), text, "application/json", list(baseline.notes))
                out.append(_check(self.name, "A", endpoint, spec, f"Actor A must not access/modify {foreign.name} object by changing JSON field {path}", "critical", {"foreign_actor": foreign.name, "old": old, "new": new, "field": path}))
        return out

class LowRoleAccess:
    name="low_role_access"
    def generate(self, config, endpoint, baseline, actors, corpus, baselines):
        if not env_bool("ALISX_V6_CHECK_LOW_ROLE", True): return []
        low=next((a for a in actors if a.name=="LOW"), None)
        if not low: return []
        spec=set_actor_headers(baseline, low.headers)
        return [_check(self.name, "LOW", endpoint, spec, "LOW role must not access high/private resource", "high")]
