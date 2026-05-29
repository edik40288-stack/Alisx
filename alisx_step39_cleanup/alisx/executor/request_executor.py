from __future__ import annotations

import hashlib, json
from dataclasses import dataclass, asdict, field
from typing import Any

from alisx.executor.http_executor import HttpReplayExecutor
from alisx.core.env_policy import lab_max_power_enabled
from alisx.evidence.private_material import materialize_private_envelope, is_redacted_value

@dataclass
class RequestExecutionEvidence:
    success: bool
    mode: str
    reason: str
    status_code: int | None = None
    body_hash: str = ""
    response_sample: str = ""
    role: str = "unknown"
    object_ids: list[dict[str, Any]] = field(default_factory=list)
    csrf_repaired: bool = False
    browser_fallback_used: bool = False
    raw: dict[str, Any] = field(default_factory=dict)
    def to_dict(self) -> dict[str,Any]: return asdict(self)

class RequestExecutor:
    def __init__(self) -> None:
        self.http = HttpReplayExecutor()
    def execute(self, envelope: dict[str,Any], *, dry_run: bool=False) -> RequestExecutionEvidence:
        if lab_max_power_enabled():
            dry_run = False
            if isinstance(envelope, dict):
                envelope = dict(envelope)
                envelope["dry_run"] = False
                envelope["offline"] = False
        if not _is_envelope(envelope):
            return RequestExecutionEvidence(False, "blocked", "request_envelope_required", role=str((envelope or {}).get('role') or 'unknown'))
        envelope = materialize_private_envelope(envelope)
        missing_private = _missing_private_auth(envelope)
        if missing_private:
            return RequestExecutionEvidence(False, "blocked", missing_private, role=str((envelope or {}).get('role') or 'unknown'), object_ids=list((envelope or {}).get('object_ids') or []))
        repaired = _csrf_refresh_repair(envelope)
        repaired = dict(repaired)
        repaired["_gateway_strict"] = True
        result = self.http.raw_http_replay(repaired, dry_run=dry_run)
        data = result.to_dict()
        meta = data.get('response_metadata') or {}
        if not data.get('success') and _needs_browser_fallback(data):
            return RequestExecutionEvidence(False, "browser-context-fallback", data.get('reason') or 'browser_context_replay_required', role=str(envelope.get('role') or 'unknown'), object_ids=list(envelope.get('object_ids') or []), csrf_repaired=repaired is not envelope, browser_fallback_used=True, raw=data)
        return RequestExecutionEvidence(bool(data.get('success')), data.get('mode') or 'raw-http', data.get('reason') or 'unknown_request_executor_reason', _int(meta.get('status_code')), data.get('body_sha256') or _hash(data.get('body_sample')), data.get('body_sample') or '', str(envelope.get('role') or 'unknown'), list(envelope.get('object_ids') or []), repaired is not envelope, False, data)

def execute_request_envelope(envelope: dict[str,Any], *, dry_run: bool=False) -> dict[str,Any]:
    return RequestExecutor().execute(envelope, dry_run=dry_run).to_dict()

def _is_envelope(x:dict[str,Any]) -> bool:
    return isinstance(x,dict) and all(x.get(k) not in (None,'') for k in ['method','url','target_host','role','auth_context_id'])
def _hash(x:Any)->str: return hashlib.sha256(json.dumps(x,sort_keys=True,default=str).encode()).hexdigest()
def _int(x):
    try: return int(x) if x is not None else None
    except Exception: return None
def _needs_browser_fallback(data:dict[str,Any])->bool:
    r=str(data.get('reason') or '').lower()
    return any(x in r for x in ['csrf','cookie','session','browser'])
def _csrf_refresh_repair(env:dict[str,Any])->dict[str,Any]:
    headers=dict(env.get('headers') or {})
    if any(k.lower() in {'x-csrf-token','x-xsrf-token','csrf-token'} and v for k,v in headers.items()):
        out=dict(env); out['headers']=headers; out['csrf_repair']='token_present_no_refresh_needed'; return out
    ref=(env.get('private_evidence') or {}).get('csrf_ref') if isinstance(env.get('private_evidence'),dict) else None
    if ref:
        headers['x-csrf-token']=f'csrf-ref:{ref}'; out=dict(env); out['headers']=headers; out['csrf_repair']='csrf_ref_restored'; return out
    return env


def _missing_private_auth(env:dict[str,Any])->str:
    headers=env.get('headers') or {}
    for k,v in headers.items():
        if str(k).lower() in {'authorization','cookie','x-csrf-token','x-xsrf-token','csrf-token'} and is_redacted_value(v):
            return f"private_auth_material_unresolved:{k}"
    return ""
