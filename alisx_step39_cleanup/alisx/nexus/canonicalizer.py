from __future__ import annotations

import hashlib, json, re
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
    u=urlparse(url); parts=[re.sub(r'(?i)^[0-9a-f-]{8,}$','{id}',x) for x in u.path.split('/') if x]
    parts=[('{id}' if re.fullmatch(r'\d+',x) else x) for x in parts]
    return f"{method.upper()} {u.hostname or ''}/" + '/'.join(parts)
def is_noise(url:str,headers=None,resource_type=''):
    u=url.lower(); path=urlparse(url).path.lower(); ct=((headers or {}).get('content-type') or (headers or {}).get('Content-Type') or '').lower()
    return resource_type in {'image','font','stylesheet','media'} or path.endswith(NOISE_EXT) or any(h in u for h in NOISE_HINTS) or ('image/' in ct or 'font/' in ct)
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
                if re.search(r'(^id$|_id$|Id$|uuid|object)',str(k)) and isinstance(v,(str,int)):
                    ids.append({'path':(path+'.'+str(k)).strip('.'),'value':str(v)})
                walk(v,(path+'.'+str(k)).strip('.'))
        elif isinstance(x,list):
            for i,v in enumerate(x): walk(v,f'{path}[{i}]')
    walk(obj); return ids

from alisx.nexus.request_envelope import from_capture

def sanitize_public(raw:dict[str,Any])->dict[str,Any]:
    data=json.loads(json.dumps(raw,default=str)); req=data.get('request',data); headers=req.get('headers') or {}
    public,private=split_headers(headers); req['headers']=public
    if 'cookies' in req: req['cookies']='***private:cookies_ref***'
    data.setdefault('private_evidence_ref', f"private_{sha(private)}")
    return data

def canonicalize(raw:dict[str,Any], real_target_run:bool=True)->dict[str,Any]:
    url=(raw.get('request',raw).get('url') or raw.get('url') or '')
    if real_target_run and host(url) in {'example.com','www.example.com'}:
        raise ValueError('example.com is forbidden in real target runs')
    env=from_capture(raw)
    d=env.to_dict(); d['canonical_ref']=f"canonical_{sha(d)}"; d['raw_ref']=raw.get('raw_ref') or f"raw_{sha(raw)}"; d['route_key']=route_key(d['url'],d['method'])
    return d

def build_canonical_corpus(items:list[dict[str,Any]], output_path:str|Path|None=None, real_target_run:bool=True)->dict[str,Any]:
    canon=[]; errors=[]
    for i,item in enumerate(items):
        try: canon.append(canonicalize(item,real_target_run))
        except Exception as e: errors.append({'index':i,'error':str(e)})
    raw_to=len(canon)/max(1,len(items)); example=sum(1 for c in canon if host(c.get('url','')) in {'example.com','www.example.com'})
    report={'generated_at':utcnow(),'canonical':canon,'errors':errors,'metrics':{'raw_to_canonical_rate':raw_to,'example_routes':example}}
    if output_path: write_json(output_path,report)
    return report
