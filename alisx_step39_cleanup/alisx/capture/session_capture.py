from __future__ import annotations

from pathlib import Path
from typing import Any

from alisx.core.request_utils import marker_from_headers_body, split_headers, utcnow, write_json

def build_session_contexts(items:list[dict[str,Any]], output_path:str|Path|None=None, private_dir:str|Path|None=None)->dict[str,Any]:
    private_dir=Path(private_dir or (Path(output_path).parent/'private_evidence' if output_path else 'private_evidence')); private_dir.mkdir(parents=True,exist_ok=True)
    contexts=[]
    for i,x in enumerate(items):
        req=x.get('request',x); headers=req.get('headers') or {}; body=req.get('body',x.get('body')); public,private=split_headers(headers)
        cookies={k:v for k,v in headers.items() if k.lower()=='cookie'}; auth={k:v for k,v in private.items() if k.lower()!='cookie'}
        auth_id=x.get('auth_context_id') or f"auth_{marker_from_headers_body(headers,body)}"; priv_ref=f"{auth_id}.json"
        write_json(private_dir/priv_ref, {'cookies':cookies,'authorization_csrf':auth})
        fresh=bool(auth or cookies); contexts.append({'auth_context_id':auth_id,'capture_id':x.get('capture_id') or f'capture_{i}','public_headers':public,'private_evidence_ref':str(Path('private_evidence')/priv_ref),'session_state':'fresh' if fresh else 'stale','fresh_session':fresh})
    rate=sum(1 for c in contexts if c.get('auth_context_id'))/max(1,len(contexts))
    out={'generated_at':utcnow(),'session_contexts':contexts,'metrics':{'auth_context_rate':rate}}
    if output_path: write_json(output_path,out)
    return out
