from __future__ import annotations
from urllib.parse import urlparse
from typing import Any
from alisx.core.models import RequestEnvelope, EndpointCapability, MethodClass
from alisx.analyzers.extractors import flatten, guess_kind
from alisx.analyzers.noise import noise_score, impact_score, SENSITIVE_FIELDS

READ_METHODS={"GET"}
MUTATION_METHODS={"POST","PUT","PATCH","DELETE"}

def normalize_endpoint(url: str) -> str:
    p=urlparse(url)
    return f"{p.scheme}://{p.netloc}{p.path}"

def classify_method(method: str, body: Any = None) -> MethodClass:
    m=method.upper()
    if m in READ_METHODS: return MethodClass.READ
    if m in {"PUT","PATCH","DELETE"}: return MethodClass.MUTATION
    if m == "POST":
        txt=str(body or "").lower()
        if "mutation" in txt or any(x in txt for x in ["create", "update", "delete", "submit", "withdraw", "deposit", "cancel", "approve"]):
            return MethodClass.MUTATION
        return MethodClass.READ
    return MethodClass.UNKNOWN

def sensitive_paths(blob: Any) -> list[str]:
    paths=[]
    for p,v in flatten(blob) if blob is not None else []:
        low=p.lower().replace("_","")
        if any(s.replace("_","") in low for s in SENSITIVE_FIELDS):
            paths.append(p)
    return sorted(set(paths))[:100]

def capability_from_request(env: RequestEnvelope) -> EndpointCapability:
    endpoint=normalize_endpoint(env.url)
    text=" ".join([endpoint, str(env.body)[:5000], str(env.response_body)[:5000]])
    accepts=[]; returns=[]
    for p,v in flatten(env.body) if env.body is not None else []:
        k=guess_kind(p,str(v))
        if k not in {"scalar"}: accepts.append(k)
    for p,v in flatten(env.response_body) if env.response_body is not None else []:
        k=guess_kind(p,str(v))
        if k not in {"scalar"}: returns.append(k)
    sp=sensitive_paths(env.response_body)
    return EndpointCapability(
        endpoint=endpoint, method=env.method, method_class=classify_method(env.method, env.body),
        accepts=sorted(set(accepts)), returns=sorted(set(returns)), sensitive_fields=sp,
        noise_score=noise_score(text), impact_score=impact_score(text), seen_roles=[env.role.value],
    )
