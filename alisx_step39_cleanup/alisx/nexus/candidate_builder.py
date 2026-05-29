from __future__ import annotations

import hashlib, json, re
from alisx.nexus.route_inference import route_key as inferred_route_key, looks_like_business_id, looks_like_opaque_id
from alisx.knowledge.bug_class_quality import enrich_candidate_metadata
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

SECRET_HEADERS={"authorization","cookie","set-cookie","x-csrf-token","x-xsrf-token","csrf-token","x-csrf","x-xsrf"}
NOISE_EXT=(".png",".jpg",".jpeg",".gif",".svg",".ico",".css",".js",".map",".woff",".woff2",".ttf",".otf",".mp4",".webm")
NOISE_HINTS=("cdn","static","analytics","gtm","google-analytics","hotjar","segment","mixpanel","sentry","datadog","amplitude")
HIGH_VALUE=("wallet","kyc","withdraw","session","settings","transaction","api_key","apikey","api-key","account","profile")
def utcnow(): return datetime.now(timezone.utc).isoformat()
def sha(v:Any)->str: return hashlib.sha256(json.dumps(v,sort_keys=True,default=str).encode()).hexdigest()[:20]
def write_json(path,data): Path(path).parent.mkdir(parents=True,exist_ok=True); Path(path).write_text(json.dumps(data,ensure_ascii=False,indent=2,sort_keys=True),encoding='utf-8')
def host(url:str)->str: return (urlparse(url).hostname or '').lower()
def route_key(url:str,method:str='GET')->str:
    return inferred_route_key(url, method)
def is_noise(url:str,headers=None,resource_type=''):
    u=url.lower(); path=urlparse(url).path.lower(); ct=((headers or {}).get('content-type') or (headers or {}).get('Content-Type') or '').lower(); return resource_type in {'image','font','stylesheet','media'} or path.endswith(NOISE_EXT) or any(h in u for h in NOISE_HINTS) or ('image/' in ct or 'font/' in ct)
def body_present(method:str,body:Any)->bool: return method.upper() not in {'POST','PATCH','PUT','DELETE'} or body not in (None,'',{},[])
def extract_object_ids(obj:Any):
    ids=[]
    def walk(x,path=''):
        if isinstance(x,dict):
            for k,v in x.items():
                if (re.search(r'(^id$|_id$|Id$|uuid|object|case|intent|approval|flow|request)',str(k)) or looks_like_business_id(v, key_hint=str(k)) or looks_like_opaque_id(v)) and isinstance(v,(str,int)): ids.append({'path':(path+'.'+str(k)).strip('.'),'value':str(v)})
                walk(v,(path+'.'+str(k)).strip('.'))
        elif isinstance(x,list):
            for i,v in enumerate(x): walk(v,f'{path}[{i}]')
    walk(obj); return ids

def build_candidate(envelope:dict[str,Any])->dict[str,Any]|None:
    if not envelope or not envelope.get('expected_behavior'): return None
    if not envelope.get('url') or not envelope.get('method'): return None
    if envelope.get('noise') or not envelope.get('executable', True): return None
    obj=envelope.get('object_ids') or []
    role=envelope.get('role','unknown')
    check=envelope['expected_behavior'].get('check')
    if not check: return None
    candidate = {'candidate_id':f"cand_{sha(envelope)}",'type':'replay_authorization_check' if obj else 'baseline_behavior_check','source_capture_id':envelope.get('source_capture_id'),'request_envelope':envelope,'test':{'what_checked':check,'data':{'role':role,'object_ids':obj,'route':route_key(envelope.get('url',''),envelope.get('method','GET'))},'expected':envelope.get('expected_behavior'),'actual':'to be checked','verdict':'pending','why':'candidate is executable only after envelope, auth context and expected behavior exist'},'executable':True}
    candidate['metadata'] = enrich_candidate_metadata({'source':'candidate_builder'}, envelope)
    return candidate

def build_executable_hypotheses(envelopes:list[dict[str,Any]], output_path:str|Path|None=None)->dict[str,Any]:
    c=[x for e in envelopes if (x:=build_candidate(e))]
    rate=len(c)/max(1,len([e for e in envelopes if not e.get('noise')]))
    out={'generated_at':utcnow(),'hypotheses':c,'metrics':{'executable_hypotheses':rate}}
    if output_path: write_json(output_path,out)
    return out
