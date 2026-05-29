from __future__ import annotations

import hashlib, json, re
from alisx.nexus.route_inference import route_key as inferred_route_key, looks_like_business_id
from alisx.core.request_triage import triage_request, TriageBucket
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse, parse_qsl

SECRET_HEADERS={"authorization","cookie","set-cookie","x-csrf-token","x-xsrf-token","csrf-token","x-csrf","x-xsrf"}
NOISE_EXT=(".png",".jpg",".jpeg",".gif",".svg",".ico",".css",".js",".map",".woff",".woff2",".ttf",".otf",".mp4",".webm")
NOISE_HINTS=("cdn","static","analytics","gtm","google-analytics","hotjar","segment","mixpanel","sentry","datadog","amplitude")
HIGH_VALUE=("wallet","kyc","withdraw","session","settings","transaction","api_key","apikey","api-key","account","profile")

def utcnow(): return datetime.now(timezone.utc).isoformat()
def sha(v:Any)->str: return hashlib.sha256(json.dumps(v,sort_keys=True,default=str).encode()).hexdigest()[:20]
def read_json(path):
    return json.loads(Path(path).read_text(encoding='utf-8'))
def write_json(path,data):
    Path(path).parent.mkdir(parents=True,exist_ok=True); Path(path).write_text(json.dumps(data,ensure_ascii=False,indent=2,sort_keys=True),encoding='utf-8')
def host(url:str)->str: return (urlparse(url).hostname or '').lower()
def route_key(url:str,method:str='GET')->str:
    return inferred_route_key(url, method)
def is_noise(url:str,headers=None,resource_type='',method='GET',body=None):
    return triage_request(url, method, headers, body, resource_type).bucket == TriageBucket.DROP
def body_present(method:str,body:Any)->bool:
    return method.upper() not in {'POST','PATCH','PUT','DELETE'} or body not in (None,'',{},[])
def marker_from_headers_body(headers:dict|None, body:Any=None, cookies_ref:str|None=None)->str:
    h=headers or {}; candidates=[]
    for k,v in h.items():
        lk=k.lower()
        if lk in {'x-account-id','x-user-id','x-login','x-email','x-session-id'}: candidates.append(f'{lk}:{v}')
    if isinstance(body,dict):
        for k in ('account_id','user_id','email','username','owner_id'):
            if body.get(k): candidates.append(f'{k}:{body[k]}')
    if cookies_ref: candidates.append(f'cookies:{cookies_ref}')
    return sha(candidates or h)
def split_headers(headers:dict|None):
    public,private={},{}
    for k,v in (headers or {}).items():
        if k.lower() in SECRET_HEADERS:
            private[k]=v; public[k]=f"***private:{sha(str(v))}***"
        else: public[k]=v
    return public,private
def extract_object_ids(obj:Any):
    ids=[]
    def walk(x,path=''):
        if isinstance(x,dict):
            for k,v in x.items():
                if (re.search(r'(^id$|_id$|Id$|uuid|object)',str(k)) or looks_like_business_id(v, key_hint=str(k))) and isinstance(v,(str,int)):
                    ids.append({'path':(path+'.'+str(k)).strip('.'),'value':str(v)})
                walk(v,(path+'.'+str(k)).strip('.'))
        elif isinstance(x,list):
            for i,v in enumerate(x): walk(v,f'{path}[{i}]')
    walk(obj); return ids

@dataclass
class RequestEnvelope:
    method: str
    url: str
    target_host: str
    role: str
    auth_context_id: str
    headers: dict[str, Any]
    cookies_ref: str | None
    body: Any
    graphql: dict[str, Any] | None
    object_ids: list[dict[str, str]]
    source_capture_id: str
    expected_behavior: dict[str, Any]
    raw_ref: str | None = None
    canonical_ref: str | None = None
    account_marker: str | None = None
    paired_route_id: str | None = None
    noise: bool = False
    executable: bool = True
    private_evidence: dict[str, Any] | None = None
    private_evidence_ref: str | None = None
    triage: dict[str, Any] | None = None
    triage_bucket: str = "SHADOW"
    business_score: int = 0

    def to_dict(self): return asdict(self)


def expected_for(role:str, method:str, url:str, object_ids:list|None=None)->dict[str,Any]:
    deny = role == 'attacker' and bool(object_ids)
    return {'check':'authorization_boundary' if deny else 'baseline_access','expected_status':[403,404] if deny else [200,201,204,304], 'deny_expected': deny, 'explain':'attacker replay of victim object must be denied' if deny else 'same-owner/public baseline should not be flagged'}


def from_capture(raw:dict[str,Any], source_capture_id:str|None=None)->RequestEnvelope:
    req=raw.get('request',raw); ctx=raw.get('capture_context',{})
    method=(req.get('method') or raw.get('method') or 'GET').upper(); url=req.get('url') or raw.get('url') or ''
    headers=req.get('headers') or raw.get('headers') or {}; body=req.get('body', raw.get('body'))
    gql=raw.get('graphql') or ctx.get('graphql')
    object_ids=extract_object_ids(body) + extract_object_ids(gql or {})
    role=raw.get('role') or raw.get('capture_role') or ctx.get('role') or 'unknown'
    cookies_ref=raw.get('cookies_ref') or ctx.get('cookies_ref')
    auth_context_id=raw.get('auth_context_id') or ctx.get('auth_context_id') or f"auth_{marker_from_headers_body(headers,body,cookies_ref)}"
    triage=triage_request(url, method, headers, body, ctx.get('resource_type',''))
    return RequestEnvelope(method,url,host(url),role,auth_context_id,headers,cookies_ref,body,gql,object_ids,source_capture_id or raw.get('capture_id') or sha(raw),expected_for(role,method,url,object_ids),raw_ref=raw.get('raw_ref'),account_marker=raw.get('account_marker') or marker_from_headers_body(headers,body,cookies_ref),noise=triage.bucket == TriageBucket.DROP,executable=body_present(method,body) and triage.bucket != TriageBucket.DROP,private_evidence=raw.get('private_evidence') or ctx.get('private_evidence'),private_evidence_ref=raw.get('private_evidence_ref') or ctx.get('private_evidence_ref'),triage=triage.to_dict(),triage_bucket=triage.bucket.value,business_score=triage.score)


def build_request_envelopes(items:list[dict[str,Any]], output_path:str|Path|None=None)->dict[str,Any]:
    envelopes=[from_capture(x, x.get('capture_id') or f'capture_{i}').to_dict() for i,x in enumerate(items)]
    full=sum(1 for e in envelopes if all(e.get(k) is not None for k in ['method','url','target_host','role','auth_context_id','headers','source_capture_id','expected_behavior']))
    report={'generated_at':utcnow(),'envelopes':envelopes,'metrics':{'full_envelope_rate': full / max(1,len(envelopes))}}
    if output_path: write_json(output_path, report)
    return report
