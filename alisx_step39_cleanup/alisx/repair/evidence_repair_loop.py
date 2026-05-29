from __future__ import annotations
import json,time
from pathlib import Path
from typing import Any

class EvidenceRepairLoop:
    """Deterministic repair adapter. It only fills missing evidence from raw capture/probes; it never changes verdicts."""
    def repair(self, candidates:Any, *, raw_capture:dict[str,Any]|None=None, reports_dir:str|Path|None=None) -> dict[str,Any]:
        rows=candidates.get('rows') if isinstance(candidates,dict) else candidates
        rows=[r.copy() for r in (rows or []) if isinstance(r,dict)]
        raw_capture=raw_capture or {}
        fixed=0; actions=[]
        for r in rows:
            raw=(raw_capture.get(str(r.get('raw_ref'))) or raw_capture.get(str(r.get('source_capture_id'))) or {}) if isinstance(raw_capture,dict) else {}
            if not r.get('headers') and raw.get('headers'):
                r['headers']=raw['headers']; fixed+=1; actions.append({'candidate_id':r.get('candidate_id'),'repair':'missing_headers_from_raw_capture'})
            if not r.get('body') and raw.get('body'):
                r['body']=raw['body']; fixed+=1; actions.append({'candidate_id':r.get('candidate_id'),'repair':'missing_body_from_capture'})
            if not r.get('object_owner') and (r.get('owner_id') or raw.get('owner_id') or raw.get('account_id')):
                r['object_owner']=r.get('owner_id') or raw.get('owner_id') or raw.get('account_id'); fixed+=1; actions.append({'candidate_id':r.get('candidate_id'),'repair':'missing_owner_ownership_probe'})
            if not r.get('replay_status'):
                r['replay_status']='pending'; actions.append({'candidate_id':r.get('candidate_id'),'repair':'missing_replay_rerun_required'})
            if not r.get('impact'):
                r['impact']='private data' if any(k in json.dumps(r).lower() for k in ('email','wallet','balance','kyc','token')) else 'public/no impact'; fixed+=1; actions.append({'candidate_id':r.get('candidate_id'),'repair':'missing_impact_classifier'})
        rate=fixed/max(1,len(rows))
        result={'generated_at':time.time(),'repair_success_rate':rate,'fixed_fields':fixed,'rows':rows,'actions':actions}
        if reports_dir:
            p=Path(reports_dir); p.mkdir(parents=True,exist_ok=True); (p/'EVIDENCE_REPAIR_REPORT.json').write_text(json.dumps(result,indent=2,ensure_ascii=False,default=str),encoding='utf-8')
        return result

def repair_evidence(candidates:Any, **kw)->dict[str,Any]:
    return EvidenceRepairLoop().repair(candidates,**kw)
