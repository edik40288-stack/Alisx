from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from alisx.core.request_utils import extract_object_ids, sha, utcnow, write_json

def parse_graphql(raw:dict[str,Any])->dict[str,Any]|None:
    req=raw.get('request',raw); body=req.get('body',raw.get('body')); headers=req.get('headers') or {}; url=req.get('url') or raw.get('url') or ''
    if isinstance(body,str):
        try: body=json.loads(body)
        except Exception: body={'query':body} if 'graphql' in url.lower() else None
    if not isinstance(body,dict) or not any(k in body for k in ('query','operationName','variables','extensions')): return None
    return {'operationName':body.get('operationName'),'query':body.get('query'),'variables':body.get('variables') or {},'extensions':body.get('extensions') or {},'raw_request_ref':raw.get('raw_ref') or f"raw_{sha(raw)}",'original_content_type':headers.get('content-type') or headers.get('Content-Type'),'csrf_headers':{k:v for k,v in headers.items() if 'csrf' in k.lower() or 'xsrf' in k.lower()},'object_ids':extract_object_ids(body.get('variables') or {})}

def build_graphql_envelopes(items:list[dict[str,Any]], output_path:str|Path|None=None)->dict[str,Any]:
    env=[g for x in items if (g:=parse_graphql(x))]
    full=sum(1 for g in env if g.get('query') is not None and g.get('raw_request_ref'))
    out={'generated_at':utcnow(),'graphql_envelopes':env,'metrics':{'graphql_full_envelope_rate': full/max(1,len(env))}}
    if output_path: write_json(output_path,out)
    return out
