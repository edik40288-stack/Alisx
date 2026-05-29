from __future__ import annotations
from pathlib import Path
import json
from dataclasses import asdict
from alisx.core.state import HunterState
from alisx.core.models import Mission, Finding

class Reporter:
    def __init__(self, out_dir: str | Path = "data/reports"):
        self.out=Path(out_dir); self.out.mkdir(parents=True, exist_ok=True)

    def write_state(self, state: HunterState):
        data=state.to_dict()
        (self.out/"STATE.json").write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
        md=["# ALIS X State", "", f"Requests: **{data['requests']}**", f"Objects: **{len(data['objects'])}**", f"Endpoints: **{len(data['endpoints'])}**", ""]
        md.append("## Top endpoints")
        for e in sorted(data["endpoints"], key=lambda x: x.get("impact_score",0), reverse=True)[:30]:
            md.append(f"- `{e['method']} {e['endpoint']}` impact={e['impact_score']} noise={e['noise_score']} accepts={','.join(e['accepts'])} returns={','.join(e['returns'])}")
        (self.out/"STATE.md").write_text("\n".join(md), encoding="utf-8")

    def write_plan(self, missions: list[Mission]):
        (self.out/"EXHIBIT_MISSIONS.json").write_text(json.dumps([asdict(m) for m in missions], indent=2, ensure_ascii=False), encoding="utf-8")
        md=["# ALIS X Exhibit Plan", "", "Generated missions are ranked by impact, proof potential, and noise filters.", ""]
        for i,m in enumerate(missions[:80],1):
            md.append(f"## {i}. {m.title}")
            md.append(f"- id: `{m.id}`")
            md.append(f"- category: `{m.category}`")
            md.append(f"- priority: **{m.priority}**")
            md.append(f"- endpoint: `{m.method} {m.endpoint}`")
            md.append(f"- objects: `{', '.join(m.object_kinds) or '-'}`")
            md.append(f"- hypothesis: {m.hypothesis}")
            if m.blockers: md.append(f"- blockers: {', '.join(m.blockers)}")
            md.append("")
        (self.out/"EXHIBIT_PLAN.md").write_text("\n".join(md), encoding="utf-8")

    def write_findings(self, findings: list[Finding]):
        payload=[]
        for f in findings:
            row=f.to_dict()
            row["verification_stage"] = row.get("verification_stage") or "SUSPECT"
            row["canonical_confirmed"] = False
            row["report_contract"] = "legacy reporter cannot emit canonical CONFIRMED; use FINAL_DECISIONS.json"
            payload.append(row)
        (self.out/"CONFIRMED_VULNS.json").write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
        md=["# Legacy Findings — Not Canonical Confirmed", "", "This legacy file is retained for compatibility. It does not mean vulnerabilities are confirmed. Canonical confirmed findings live in FINAL_DECISIONS.json / confirmed_findings.md after execution + readback.", ""]
        if not findings:
            md.append("No legacy findings.")
        for f in findings:
            md += [f"## {f.title}", f"- verification_stage: `SUSPECT`", f"- canonical_confirmed: **False**", f"- severity: **{f.severity}**", f"- category: `{f.category}`", f"- endpoint: `{f.endpoint}`", f"- confidence: `{f.confidence}`", ""]
        (self.out/"CONFIRMED_VULNS.md").write_text("\n".join(md), encoding="utf-8")
