from __future__ import annotations
import hashlib, json, re
from typing import Any

def body_hash(body:Any)->str: return hashlib.sha256(json.dumps(body,sort_keys=True,default=str).encode()).hexdigest()
def semantic_hash(body:Any)->str:
    text=json.dumps(body,sort_keys=True,default=str).lower()
    text=re.sub(r'"?(timestamp|time|date|nonce|request_id|trace_id)"?\s*:\s*"?[^"]+"?','',text)
    text=re.sub(r'\d{10,}','<num>',text)
    return hashlib.sha256(text.encode()).hexdigest()
def evaluate_replay_stability(repeats:list[dict[str,Any]], min_repeats:int=2)->dict[str,Any]:
    considered=repeats[:3]
    statuses=[r.get('status_code') or r.get('status') for r in considered]
    bodies=[r.get('body') if 'body' in r else r.get('response_sample') for r in considered]
    bh=[r.get('body_hash') or body_hash(b) for r,b in zip(considered,bodies)]
    sh=[r.get('semantic_hash') or semantic_hash(b) for r,b in zip(considered,bodies)]
    status_stable=len(set(statuses))<=1 if statuses else False
    body_stable=len(set(bh))<=1 if bh else False
    semantic_stable=len(set(sh))<=1 if sh else False
    score=sum([status_stable,body_stable,semantic_stable])/3 if len(considered)>=min_repeats else 0.0
    return {'repeat_count':len(considered),'status_stability':status_stable,'body_hash_stability':body_stable,'semantic_hash_stability':semantic_stable,'replay_stability':score,'deterministic_replay_ready': score>=0.90 and len(considered)>=min_repeats,'status_values':statuses,'body_hashes':bh,'semantic_hashes':sh}

def compare_observations(observations:list[Any])->dict[str,Any]:
    """Legacy replay harness compatibility: compare ReplayObservation objects."""
    obs=list(observations or [])
    if not obs:
        return {'stable':False,'confidence':0.0,'reason':'no_observations'}
    missing=[o for o in obs if getattr(o,'status',None)=='MISSING']
    statuses=[getattr(o,'status_code',None) for o in obs if getattr(o,'status_code',None) is not None]
    body_hashes=[getattr(o,'body_hash','') for o in obs if getattr(o,'body_hash','')]
    errors=[getattr(o,'error','') for o in obs if getattr(o,'error','')]
    status_stable=len(set(statuses))<=1 if statuses else not errors
    body_stable=len(set(body_hashes))<=1 if body_hashes else True
    stable=not missing and not errors and status_stable and body_stable
    confidence=sum([not bool(missing), not bool(errors), status_stable, body_stable])/4
    return {'stable':stable,'confidence':confidence,'status_stability':status_stable,'body_hash_stability':body_stable,'missing_count':len(missing),'error_count':len(errors)}
