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

CATEGORIES=('noise','public','auth','wallet','kyc','withdraw','session','settings','transaction','api_key')

def classify_endpoint(envelope:dict[str,Any])->dict[str,Any]:
    url=envelope.get('url') or envelope.get('request',{}).get('url',''); method=(envelope.get('method') or envelope.get('request',{}).get('method') or 'GET').upper(); body=envelope.get('body') or envelope.get('request',{}).get('body')
    u=url.lower(); reasons=[]
    if envelope.get('noise') or is_noise(url,envelope.get('headers') or {}): return {'category':'noise','confidence':0.99,'high_value':False,'reason':'cdn/static/analytics/noise endpoint'}
    mapping=[('api_key',('api_key','apikey','api-key','token')),('withdraw',('withdraw','payout')),('wallet',('wallet','balance','deposit')),('kyc',('kyc','identity','verification')),('transaction',('transaction','transfer','order')),('settings',('settings','profile','email','password')),('session',('session','logout','login','csrf')),('auth',('auth','oauth','sso'))]
    for cat,hints in mapping:
        if any(h in u for h in hints):
            reasons.append(f'route contains {cat} marker'); return {'category':cat,'confidence':0.98,'high_value':cat not in {'auth','session'},'reason':'; '.join(reasons)}
    if method in {'POST','PATCH','PUT','DELETE'} and body_present(method,body): return {'category':'public','confidence':0.75,'high_value':False,'reason':'state-changing shape without recognized impact marker'}
    return {'category':'public','confidence':0.9,'high_value':False,'reason':'no high-value route marker'}

def build_target_classification(envelopes:list[dict[str,Any]], output_path:str|Path|None=None)->dict[str,Any]:
    rows=[]
    for e in envelopes:
        c=classify_endpoint(e); rows.append({'source_capture_id':e.get('source_capture_id'),'canonical_ref':e.get('canonical_ref'),'route_key':e.get('route_key') or route_key(e.get('url',''),e.get('method','GET')),'classification':c})
    rate=sum(1 for r in rows if r['classification']['category'] in CATEGORIES)/max(1,len(rows))
    out={'generated_at':utcnow(),'targets':rows,'metrics':{'classified_rate':rate}}
    if output_path: write_json(output_path,out)
    return out
