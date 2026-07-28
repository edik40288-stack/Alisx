from __future__ import annotations
import json
from stage2_core.models import RequestSpec
from stage2_core.professional.models import ProfessionalCheck
from stage2_core.professional.request_mutation import safe_json
from stage2_core.util import sha256_bytes
from stage2_core.env import env_bool, env_csv, env_int

def _check(family, actor, ep, spec, rule, sev="high", evidence=None):
    return ProfessionalCheck("v6_"+sha256_bytes((family+actor+ep.id+spec.url+str(spec.body_text)+str(evidence)).encode())[:16], family, actor, "A", ep.id, spec.method, spec.url, spec.headers, spec.body_text, spec.content_type, rule, sev, evidence or {})

def _json_body(base):
    body=safe_json(base.body_text)
    return body if isinstance(body, dict) else {}

class PriceAmountTamper:
    name="price_amount_tamper"
    def generate(self, config, endpoint, baseline, actors, corpus, baselines):
        if not env_bool("ALISX_V6_CHECK_PRICE_AMOUNT_TAMPER", True): return []
        if baseline.method.upper() not in {"POST","PUT","PATCH"}: return []
        body=_json_body(baseline)
        out=[]
        fields=env_csv("ALISX_V6_PRICE_FIELDS", ["price","amount","total","subtotal","discount","quantity","currencyAmount","billingAmount"])
        for f in fields[:env_int("ALISX_V6_MAX_PRICE_FIELDS", 12)]:
            o=dict(body); o[f]=0
            text=json.dumps(o, ensure_ascii=False)
            spec=RequestSpec(endpoint.id+":price", baseline.method, baseline.url, {**baseline.headers,"Content-Type":"application/json"}, text.encode(), text, "application/json", list(baseline.notes))
            out.append(_check(self.name, "A", endpoint, spec, f"Client must not be able to tamper trusted price/amount field {f}", "critical", {"field": f, "value": 0}))
        return out

class StateJump:
    name="state_jump"
    def generate(self, config, endpoint, baseline, actors, corpus, baselines):
        if not env_bool("ALISX_V6_CHECK_STATE_JUMP", True): return []
        if baseline.method.upper() not in {"POST","PUT","PATCH"}: return []
        body=_json_body(baseline); out=[]
        for f in env_csv("ALISX_V6_STATE_FIELDS", ["status","state","workflowState","paymentStatus","subscriptionStatus","verified","approved"]):
            for val in env_csv("ALISX_V6_STATE_VALUES", ["approved","paid","active","verified","complete","completed"]):
                o=dict(body); o[f]=val
                text=json.dumps(o, ensure_ascii=False)
                spec=RequestSpec(endpoint.id+":state", baseline.method, baseline.url, {**baseline.headers,"Content-Type":"application/json"}, text.encode(), text, "application/json", list(baseline.notes))
                out.append(_check(self.name, "A", endpoint, spec, f"Client must not jump business state {f} to {val}", "critical", {"field": f, "value": val}))
                break
        return out[:env_int("ALISX_V6_MAX_STATE_JUMPS", 12)]

class UploadFileOwnership:
    name="file_ownership"
    def generate(self, config, endpoint, baseline, actors, corpus, baselines):
        if not env_bool("ALISX_V6_CHECK_FILE_OWNERSHIP", True): return []
        if not any(x in baseline.url.lower() for x in ["file","document","upload","attachment","avatar"]): return []
        # Generate authz-oriented checks only; actual binary upload remains workflow-driven.
        out=[]
        for h in [{"X-File-Owner":"foreign"},{"X-Owner-Id":"alisx_foreign_probe"}]:
            spec=RequestSpec(endpoint.id+":fileowner", baseline.method, baseline.url, {**baseline.headers, **h}, baseline.body, baseline.body_text, baseline.content_type, list(baseline.notes))
            out.append(_check(self.name, "A", endpoint, spec, "File/document ownership must not be client-controlled", "high", h))
        return out
