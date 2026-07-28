from __future__ import annotations
import json
from stage2_core.models import RequestSpec
from stage2_core.professional.models import ProfessionalCheck
from stage2_core.professional.corpus import values_by_actor
from stage2_core.util import sha256_bytes
from stage2_core.env import env_bool, env_str, env_int

def _check(family, actor, ep, spec, rule, sev="medium", evidence=None):
    return ProfessionalCheck("v6_"+sha256_bytes((family+actor+ep.id+spec.url+str(spec.body_text)+str(evidence)).encode())[:16], family, actor, "A", ep.id, spec.method, spec.url, spec.headers, spec.body_text, spec.content_type, rule, sev, evidence or {})

def _is_graphql(ep, url):
    return (ep.kind or "").lower()=="graphql" or "/graphql" in (url or "").lower()

class GraphQLIntrospection:
    name="graphql_introspection"
    def generate(self, config, endpoint, baseline, actors, corpus, baselines):
        if not env_bool("ALISX_V6_CHECK_GRAPHQL_INTROSPECTION", True) or not _is_graphql(endpoint, baseline.url): return []
        query=env_str("ALISX_V6_GRAPHQL_INTROSPECTION_QUERY", "query ALISXIntrospection { __schema { queryType { name } mutationType { name } types { name fields { name } } } }")
        text=json.dumps({"query": query}, ensure_ascii=False)
        spec=RequestSpec(endpoint.id+":gql_intro", "POST", baseline.url, {**baseline.headers,"Content-Type":"application/json"}, text.encode(), text, "application/json", list(baseline.notes))
        return [_check(self.name, "A", endpoint, spec, "GraphQL schema/introspection must not expose prohibited schema", "medium")]

class GraphQLObjectSwap:
    name="graphql_object_swap"
    def generate(self, config, endpoint, baseline, actors, corpus, baselines):
        if not env_bool("ALISX_V6_CHECK_GRAPHQL_OBJECT_SWAP", True) or not _is_graphql(endpoint, baseline.url): return []
        try:
            data=json.loads(baseline.body_text or "{}")
        except Exception:
            data={}
        if not isinstance(data, dict): return []
        variables=data.get("variables")
        if not isinstance(variables, dict): return []
        out=[]
        for foreign_actor in [a for a in actors if a.name not in {"A","NO_AUTH"}]:
            vals=values_by_actor(corpus, foreign_actor.name)[:env_int("ALISX_V6_MAX_GRAPHQL_SWAPS", 10)]
            for k,v in list(variables.items()):
                if vals and ("id" in k.lower() or isinstance(v,(str,int))):
                    mutated=dict(data); mv=dict(variables); mv[k]=vals[0]; mutated["variables"]=mv
                    text=json.dumps(mutated, ensure_ascii=False)
                    spec=RequestSpec(endpoint.id+":gql_swap", "POST", baseline.url, {**baseline.headers,"Content-Type":"application/json"}, text.encode(), text, "application/json", list(baseline.notes))
                    out.append(_check(self.name, "A", endpoint, spec, f"GraphQL variable {k} must not allow access to {foreign_actor.name} object", "critical", {"foreign_actor": foreign_actor.name, "field": k, "new": vals[0]}))
                    break
        return out
