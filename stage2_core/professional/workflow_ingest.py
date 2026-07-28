from __future__ import annotations
import json
import hashlib
from pathlib import Path
from typing import Any
from urllib.parse import urlparse, parse_qsl

from stage2_core.models import Endpoint, Param
from stage2_core.config import Stage2Config
from stage2_core.env import env_bool, env_int, env_str


def _jsonl(path: Path) -> list[dict[str, Any]]:
    rows=[]
    if not path.exists():
        return rows
    for line in path.read_text(encoding='utf-8', errors='replace').splitlines():
        if not line.strip():
            continue
        try:
            obj=json.loads(line)
            if isinstance(obj, dict): rows.append(obj)
        except Exception:
            continue
    return rows


def _allowed(url: str, hosts: list[str]) -> bool:
    host=(urlparse(url).hostname or '').lower()
    if not host: return False
    if not hosts: return True
    for h in [x.lower().strip() for x in hosts if x.strip()]:
        if h.startswith('*.') and host.endswith(h[1:]): return True
        if host == h or host.endswith('.'+h): return True
    return False


def _params_from_request(url: str, body_text: str | None, content_type: str) -> list[Param]:
    out=[]
    parsed=urlparse(url)
    for k,v in parse_qsl(parsed.query, keep_blank_values=True):
        out.append(Param(name=k, location='query', type='String', required='observed', example=v, source='recorded_workflow'))
    for part in parsed.path.split('/'):
        if part.isdigit() and len(part)>=2:
            out.append(Param(name='path_id', location='path', type='Integer', required='observed', example=part, source='recorded_workflow'))
    if body_text:
        if 'json' in (content_type or '').lower():
            try:
                data=json.loads(body_text)
                if isinstance(data, dict):
                    def walk(o, prefix=''):
                        if isinstance(o, dict):
                            for kk,vv in o.items():
                                key=f'{prefix}.{kk}' if prefix else str(kk)
                                if isinstance(vv,(str,int,float,bool)):
                                    out.append(Param(name=key, location='body', type=type(vv).__name__, required='observed', example=vv, source='recorded_workflow'))
                                walk(vv,key)
                        elif isinstance(o,list):
                            for i,it in enumerate(o[:10]): walk(it, f'{prefix}[{i}]')
                    walk(data)
            except Exception:
                pass
        elif 'x-www-form-urlencoded' in (content_type or '').lower():
            for k,v in parse_qsl(body_text, keep_blank_values=True):
                out.append(Param(name=k, location='form', type='String', required='observed', example=v, source='recorded_workflow'))
    return out[:200]


def load_captured_workflow_endpoints(config: Stage2Config) -> list[Endpoint]:
    if not env_bool('ALISX_PRO_WORKFLOW_INGEST_ENABLED', True):
        return []
    stage1_dir = Path(env_str('ALISX_STAGE1_OUTPUT_DIR', str(config.context_path.parent)))
    paths=[]
    for actor in ['A','B','LOW']:
        p=stage1_dir / f'captured_requests_{actor}.jsonl'
        if p.exists(): paths.append((actor,p))
    extra=env_str('ALISX_PRO_CAPTURED_REQUESTS_GLOB','').strip()
    if extra:
        for p in stage1_dir.glob(extra):
            paths.append(('UNKNOWN',p))
    out=[]; seen=set(); max_items=env_int('ALISX_PRO_MAX_CAPTURED_WORKFLOW_ENDPOINTS', 2000)
    for actor,path in paths:
        for r in _jsonl(path):
            url=str(r.get('url') or '')
            method=str(r.get('method') or 'GET').upper()
            if not url or not _allowed(url, config.allowed_hosts): continue
            res=r.get('response') if isinstance(r.get('response'), dict) else {}
            status=int(res.get('status') or 0)
            resource=str(r.get('resourceType') or '').lower()
            post=r.get('postData')
            headers={str(k):str(v) for k,v in (r.get('headers') or {}).items()} if isinstance(r.get('headers'),dict) else {}
            ctype=(headers.get('content-type') or headers.get('Content-Type') or res.get('headers',{}).get('content-type') if isinstance(res.get('headers'),dict) else '') or ''
            key=(method, url, hashlib.sha256((post or '').encode()).hexdigest()[:12])
            if key in seen: continue
            seen.add(key)
            parsed=urlparse(url)
            eid='rec_' + hashlib.sha256((actor+method+url+str(post)).encode()).hexdigest()[:24]
            meta={
                'source':'recorded_workflow', 'recorded_actor':actor, 'source_file':str(path),
                'resource_type':resource, 'status':status, 'source_page_url':r.get('source_page_url'),
                'recorded_request': {'actor':actor,'method':method,'url':url,'headers':headers,'body_text':post,'content_type':ctype},
                'recorded_response': {'status':status,'headers':res.get('headers') or {}, 'body_sample':res.get('body_sample') or '', 'body_sha256':res.get('body_sha256') or '', 'content_type':res.get('mimeType') or ctype}
            }
            kind='graphql' if '/graphql' in parsed.path.lower() or ('query' in str(post or '') and 'json' in ctype.lower()) else 'api' if '/api' in parsed.path.lower() or method != 'GET' else 'page'
            out.append(Endpoint(id=eid, method=method, raw_url=url, path_template=parsed.path or url, kind=kind, content_type=ctype, params=_params_from_request(url, post, ctype), validation_status='confirmed' if status else 'observed', metadata=meta, evidence=[{'source':'recorded_workflow','actor':actor,'status':status}]))
            if len(out)>=max_items: return out
    return out
