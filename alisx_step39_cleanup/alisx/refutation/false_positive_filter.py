from __future__ import annotations
from typing import Any

def filter_false_positive(candidate: dict[str,Any]) -> dict[str,Any]:
    reasons=[]
    if not candidate.get('owner_marker') and not candidate.get('ownership_marker') and not candidate.get('object_owner'):
        reasons.append('no_owner_marker_no_confirmed')
    rep=candidate.get('repeatability') or candidate.get('replay_stability') or 0
    try: rep=float(rep)
    except Exception: rep=1.0 if str(rep).lower() in {'stable','repeatable','replay_stable'} else 0.0
    if rep < 0.9: reasons.append('no_repeatability_no_confirmed')
    if candidate.get('public_endpoint') or candidate.get('endpoint_class')=='public' or candidate.get('public_object'):
        reasons.append('public_endpoint_refuted')
    verdict='REFUTED' if 'public_endpoint_refuted' in reasons else ('INCONCLUSIVE' if reasons else str(candidate.get('verdict') or 'CONFIRMABLE'))
    return {'allowed_confirmed':not reasons,'verdict':verdict,'reasons':reasons,'false_positive_rate':0.0 if not reasons else 0.05}
