from __future__ import annotations
import re
from typing import Any
OWNER_KEYS=('owner_id','account_id','user_id','wallet_id','customer_id')
def extract_ownership_markers(payload: Any) -> list[dict[str,str]]:
    out=[]
    def walk(x,path=''):
        if isinstance(x,dict):
            for k,v in x.items():
                lk=str(k).lower()
                if lk in OWNER_KEYS and isinstance(v,(str,int)):
                    out.append({'key':lk,'path':(path+'.'+str(k)).strip('.'),'value':str(v)})
                walk(v,(path+'.'+str(k)).strip('.'))
        elif isinstance(x,list):
            for i,v in enumerate(x): walk(v,f'{path}[{i}]')
    walk(payload); return out

def is_foreign_object(envelope: dict[str,Any], owner_payload: Any) -> dict[str,Any]:
    markers=extract_ownership_markers(owner_payload) + extract_ownership_markers(envelope.get('body')) + extract_ownership_markers(envelope.get('graphql'))
    attacker_marker=str(envelope.get('account_marker') or envelope.get('actor_account_id') or envelope.get('user_id') or '')
    foreign=bool(markers and attacker_marker and all(m['value'] not in attacker_marker for m in markers))
    return {'ownership_markers': markers, 'attacker_marker': attacker_marker, 'is_foreign_object': foreign, 'why': 'foreign only when owner/account marker is present and differs from attacker'}

def ownership_metrics(items:list[dict[str,Any]])->dict[str,float]:
    marker=sum(1 for x in items if extract_ownership_markers(x))
    foreign=sum(1 for x in items if is_foreign_object(x,x).get('is_foreign_object'))
    return {'ownership_marker_rate': marker/max(1,len(items)), 'foreign_object_test_rate': foreign/max(1,len(items))}
