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

def score_candidate(c:dict[str,Any])->dict[str,Any]:
    e=c.get('request_envelope',{}); score=0; reasons=[]
    def add(n,r):
        nonlocal score; score+=n; reasons.append((n,r))
    if e.get('paired_route_id'): add(20,'role pair')
    if e.get('object_ids'): add(25,'victim object_id/object marker')
    if all(e.get(k) is not None for k in ('headers','body','auth_context_id')): add(15,'full envelope')
    if e.get('expected_behavior',{}).get('deny_expected'): add(20,'expected deny')
    if any(x in (e.get('url','').lower()) for x in HIGH_VALUE): add(15,'impact marker')
    if c.get('executable'): add(20,'replayable')
    if 'public' in e.get('expected_behavior',{}).get('check',''): add(-15,'public endpoint')
    if not body_present(e.get('method','GET'), e.get('body')): add(-30,'no body')
    if e.get('noise'): add(-100,'noise')
    return {'score':score,'score_reasons':reasons}

def prioritize(candidates:list[dict[str,Any]], output_path:str|Path|None=None, limit:int|None=None)->dict[str,Any]:
    rows=[]
    for c in candidates:
        d=dict(c); d.update(score_candidate(c)); rows.append(d)
    rows=[r for r in rows if r.get('executable') and not r.get('request_envelope',{}).get('noise')]
    rows.sort(key=lambda x:x['score'], reverse=True)
    if limit: rows=rows[:limit]
    top10=rows[:10]; out={'generated_at':utcnow(),'priority_queue':rows,'metrics':{'top30_only_executable':all(r.get('executable') for r in rows[:30]),'top10_executable':sum(1 for r in top10 if r.get('executable'))/max(1,len(top10))}}
    if output_path: write_json(output_path,out)
    return out
