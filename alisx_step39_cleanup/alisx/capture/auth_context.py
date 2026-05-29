from __future__ import annotations

from pathlib import Path
from typing import Any

from alisx.core.request_utils import marker_from_headers_body, utcnow, write_json

def infer_role(marker:str, known:dict[str,str]|None=None)->tuple[str,float]:
    known=known or {}
    if marker in known: return known[marker],0.99
    ml=marker.lower()
    if 'attacker' in ml: return 'attacker',0.99
    if 'victim' in ml: return 'victim',0.99
    return 'unknown',0.0

def build_auth_context_map(items:list[dict[str,Any]], output_path:str|Path|None=None, known_markers:dict[str,str]|None=None)->dict[str,Any]:
    entries=[]
    for i,x in enumerate(items):
        req=x.get('request',x); marker=x.get('account_marker') or marker_from_headers_body(req.get('headers') or {}, req.get('body',x.get('body')), x.get('cookies_ref'))
        role,conf=infer_role(marker,known_markers) if known_markers else (x.get('capture_role') or x.get('role') or 'unknown', 0.99 if (x.get('capture_role') or x.get('role')) in {'attacker','victim'} else 0.0)
        entries.append({'auth_context_id':x.get('auth_context_id') or f'auth_{marker}','account_marker':marker,'role':role,'role_confidence':conf,'login_state':'logged_in' if marker else 'anonymous','capture_id':x.get('capture_id') or f'capture_{i}'})
    avg=sum(e['role_confidence'] for e in entries)/max(1,len(entries))
    out={'generated_at':utcnow(),'auth_contexts':entries,'metrics':{'role_confidence':avg}}
    if output_path: write_json(output_path,out)
    return out
