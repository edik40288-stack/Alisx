from __future__ import annotations
import json,time
from pathlib import Path
from typing import Any

def _rows(x:Any)->list[dict[str,Any]]:
    if isinstance(x,list): return [r for r in x if isinstance(r,dict)]
    if isinstance(x,dict):
        for k in ('rows','results','items','execution_results','replay_results'):
            if isinstance(x.get(k),list): return [r for r in x[k] if isinstance(r,dict)]
    return []

def calculate_ultra_kpi(final_truth:Any=None, *, repair:Any=None, reports_dir:str|Path|None=None) -> dict[str,Any]:
    rows=_rows(final_truth)
    counters=final_truth.get('counters',{}) if isinstance(final_truth,dict) else {}
    total=max(1,len(rows))
    executed=sum(1 for r in rows if r.get('execution_status') not in {None,'missing','blocked','dry_run'}) or counters.get('final_executed_count',0)
    stability_vals=[]
    for r in rows:
        v=r.get('replay_stability') or r.get('stability') or (1.0 if r.get('replay_status') in {'success','executed','present'} else 0.0)
        try: stability_vals.append(float(v))
        except Exception: pass
    repair_rate=(repair or {}).get('repair_success_rate',0) if isinstance(repair,dict) else 0
    report={
        'generated_at':time.time(),'executed_rate':executed/total,'replay_stability':sum(stability_vals)/max(1,len(stability_vals)),
        'top20_closure':sum(1 for r in rows[:20] if r.get('final_verdict') in {'CONFIRMED','REFUTED'})/max(1,min(20,len(rows))),
        'confirmed':sum(1 for r in rows if r.get('final_verdict') in {'CONFIRMED','CONFIRMED_HIGH_CONFIDENCE'} or r.get('offensive_verdict')=='CONFIRMED'),'confirmed_impact':sum(1 for r in rows if r.get('final_verdict') in {'CONFIRMED','CONFIRMED_HIGH_CONFIDENCE'} or r.get('offensive_verdict')=='CONFIRMED'),'confirmed_proof':sum(1 for r in rows if r.get('final_verdict')=='CONFIRMED' or r.get('reporting_verdict')=='REPORT_READY'),'refuted':sum(1 for r in rows if r.get('final_verdict')=='REFUTED'),'inconclusive':sum(1 for r in rows if r.get('final_verdict')=='INCONCLUSIVE'),
        'repair_success':repair_rate,'weakest_layer':'unknown','gate':'FAIL'
    }
    thresholds={'executed_rate':0.80,'replay_stability':0.90,'top20_closure':0.80,'repair_success':0.70}
    failures=[k for k,v in thresholds.items() if report.get(k,0)<v]
    report['weakest_layer']=failures[0] if failures else 'none'
    report['gate']='PASS' if not failures else 'FAIL'
    if reports_dir:
        p=Path(reports_dir); p.mkdir(parents=True,exist_ok=True); (p/'KPI_REPORT.json').write_text(json.dumps(report,indent=2,ensure_ascii=False,default=str),encoding='utf-8')
    return report
