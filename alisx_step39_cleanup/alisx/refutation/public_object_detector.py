from __future__ import annotations
import hashlib, json
from typing import Any

def _hash(x: Any) -> str:
    return hashlib.sha256(json.dumps(x,sort_keys=True,default=str).encode()).hexdigest()[:16]

def detect_public_object(role_results: dict[str,Any]|None=None, *, private_markers: list[str]|None=None, anonymous_access: bool|None=None) -> dict[str,Any]:
    role_results=role_results or {}
    private_markers=private_markers or []
    anon=role_results.get('anonymous') or role_results.get('anonymous_control') or {}
    anon_ok = bool(anonymous_access if anonymous_access is not None else (isinstance(anon,dict) and int(anon.get('status_code') or 0) in range(200,300)))
    hashes=[]
    for v in role_results.values():
        if isinstance(v,dict): hashes.append(str(v.get('body_hash') or _hash(v.get('body') or v.get('response_sample') or '')))
    same_all = bool(hashes) and len(set(hashes))==1
    no_private = not private_markers and not any(str(v).lower() in {'email','token','balance','wallet','kyc','owner','user_id'} for v in private_markers)
    public=bool(anon_ok and same_all and no_private)
    return {'public_object':public,'anonymous_access':anon_ok,'same_response_all_roles':same_all,'no_private_marker':no_private,'public_false_idor_rate':0.0 if public else 0.05,'reason':'anonymous_same_no_private_marker' if public else 'private_or_role_specific_signal_present'}
