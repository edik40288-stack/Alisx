from __future__ import annotations

from pathlib import Path
from typing import Any

from alisx.core.request_triage import triage_request, TriageBucket
from alisx.core.request_utils import (
    body_present,
    host,
    route_key,
    utcnow,
    write_json,
)

def collect_requests(items:list[dict[str,Any]], output_path:str|Path|None=None)->dict[str,Any]:
    corpus=[]
    for i,x in enumerate(items):
        req=x.get('request',x); method=(req.get('method') or 'GET').upper(); url=req.get('url') or x.get('url') or ''; headers=req.get('headers') or {}; body=req.get('body',x.get('body'))
        triage=triage_request(url, method, headers, body, x.get('capture_context',{}).get('resource_type',''))
        noise=triage.bucket == TriageBucket.DROP
        executable=(not noise) and body_present(method,body)
        corpus.append({'capture_id':x.get('capture_id') or f'req_{i}','raw_request':req,'normalized_request':{'method':method,'url':url,'target_host':host(url),'headers':headers,'body':body,'route_key':route_key(url,method)},'triage':triage.to_dict(),'triage_bucket':triage.bucket.value,'business_score':triage.score,'noise':noise,'noise_reason':','.join(triage.reasons) if noise else None,'executable':executable,'blocked_reason':None if executable else ('missing_body' if not body_present(method,body) else 'noise')})
    noise_ratio=sum(1 for r in corpus if r['noise'])/max(1,len(corpus)); missing=sum(1 for r in corpus if r['normalized_request']['method'] in {'POST','PATCH','PUT','DELETE'} and r['normalized_request']['body'] in (None,'',{},[]) and r['executable'])
    buckets={b:sum(1 for r in corpus if r.get('triage_bucket')==b) for b in ('KEEP','SHADOW','DROP')}
    out={'generated_at':utcnow(),'requests':corpus,'metrics':{'noise_ratio':noise_ratio,'missing_body_executable':missing,'triage_buckets':buckets}}
    if output_path: write_json(output_path,out)
    return out
