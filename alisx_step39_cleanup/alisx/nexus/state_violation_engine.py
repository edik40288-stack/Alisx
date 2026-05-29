from __future__ import annotations

import hashlib, json, re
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
    u=urlparse(url); parts=[re.sub(r'(?i)^[0-9a-f-]{8,}$','{id}',x) for x in u.path.split('/') if x]; parts=[('{id}' if re.fullmatch(r'\d+',x) else x) for x in parts]; return f"{method.upper()} {u.hostname or ''}/" + '/'.join(parts)
def is_noise(url:str,headers=None,resource_type=''):
    u=url.lower(); path=urlparse(url).path.lower(); ct=((headers or {}).get('content-type') or (headers or {}).get('Content-Type') or '').lower(); return resource_type in {'image','font','stylesheet','media'} or path.endswith(NOISE_EXT) or any(h in u for h in NOISE_HINTS) or ('image/' in ct or 'font/' in ct)
def body_present(method:str,body:Any)->bool: return method.upper() not in {'POST','PATCH','PUT','DELETE'} or body not in (None,'',{},[])
def extract_object_ids(obj:Any):
    ids=[]
    def walk(x,path=''):
        if isinstance(x,dict):
            for k,v in x.items():
                if re.search(r'(^id$|_id$|Id$|uuid|object)',str(k)) and isinstance(v,(str,int)): ids.append({'path':(path+'.'+str(k)).strip('.'),'value':str(v)})
                walk(v,(path+'.'+str(k)).strip('.'))
        elif isinstance(x,list):
            for i,v in enumerate(x): walk(v,f'{path}[{i}]')
    walk(obj); return ids

def build_state_candidate(envelope:dict[str,Any], before_state:dict[str,Any]|None=None, after_state:dict[str,Any]|None=None, owner_map:dict[str,str]|None=None)->dict[str,Any]|None:
    objs=envelope.get('object_ids') or []
    if not objs: return None
    owner_map=owner_map or {}; owner=owner_map.get(objs[0]['value']) or envelope.get('account_marker')
    if not owner: return None
    return {'candidate_id':f"state_{sha(envelope)}",'source_capture_id':envelope.get('source_capture_id'),'before_state':before_state or {},'after_state':after_state or {},'expected_state':{'owner_preserved':True,'unauthorized_mutation':False},'actual_state':'to be checked','actor_role':envelope.get('role'),'object_owner':owner,'object_ids':objs,'why':'state violation candidate requires actor, owner, before/after and expected state'}

def build_state_violation_candidates(envelopes:list[dict[str,Any]], output_path:str|Path|None=None, owner_map:dict[str,str]|None=None)->dict[str,Any]:
    rows=[c for e in envelopes if (c:=build_state_candidate(e, owner_map=owner_map))]
    missing=sum(1 for r in rows if not r.get('object_owner'))
    out={'generated_at':utcnow(),'state_violation_candidates':rows,'metrics':{'state_candidate_without_owner':missing}}
    if output_path: write_json(output_path,out)
    return out
