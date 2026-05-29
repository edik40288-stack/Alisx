from __future__ import annotations
import json
from pathlib import Path
from dataclasses import asdict
from alisx.nexus.core import NexusEngine

class NexusReporter:
    def __init__(self, out_dir: str | Path = "data/reports"):
        self.out = Path(out_dir)
        self.out.mkdir(parents=True, exist_ok=True)

    def write(self, nexus: NexusEngine) -> None:
        data = nexus.to_dict()
        (self.out / "NEXUS_STATE.json").write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
        self._write_plan(nexus)
        self._write_coverage(nexus)
        self._write_invariants(nexus)
        self._write_exhibit(nexus)

    def _write_plan(self, nexus: NexusEngine) -> None:
        hyps = sorted(nexus.hypotheses, key=lambda h: h.priority, reverse=True)
        (self.out / "NEXUS_HYPOTHESES.json").write_text(json.dumps([asdict(h) for h in hyps], indent=2, ensure_ascii=False), encoding="utf-8")
        lines = ["# ALIS NEXUS — Hypothesis Plan", "", "Ranked proof contracts. A hypothesis is not a bug until its proof contract passes.", ""]
        for i, h in enumerate(hyps[:100], 1):
            lines += [
                f"## {i}. {h.title}",
                f"- priority: **{h.priority}**",
                f"- kind: `{h.kind}`",
                f"- endpoint: `{h.method} {h.endpoint}`",
                f"- safe mode: `{h.safe_mode}`",
                f"- confirm when: {h.proof_contract.get('confirm_when', '-')}",
                f"- required evidence: `{', '.join(h.proof_contract.get('required_evidence', []))}`",
            ]
            if h.blockers:
                lines.append(f"- blockers: {', '.join(h.blockers)}")
            lines.append("- steps:")
            for s in h.steps:
                lines.append(f"  - {s}")
            lines.append("")
        (self.out / "NEXUS_PLAN.md").write_text("\n".join(lines), encoding="utf-8")

    def _write_coverage(self, nexus: NexusEngine) -> None:
        debts = nexus.coverage_debt
        lines = ["# ALIS NEXUS — Coverage Debt", "", "This tells you exactly why strong bugs cannot be proven yet.", ""]
        if not debts:
            lines.append("No major coverage debt detected from the captured traffic.")
        for d in debts:
            lines += [
                f"## {d.flow}",
                f"- severity: **{d.severity}**",
                f"- reason: {d.reason}",
                f"- missing objects: `{', '.join(d.missing_objects) or '-'}`",
                "- next actions:",
            ]
            for a in d.next_actions:
                lines.append(f"  - {a}")
            lines.append("")
        (self.out / "NEXUS_COVERAGE_DEBT.md").write_text("\n".join(lines), encoding="utf-8")
        (self.out / "NEXUS_COVERAGE_DEBT.json").write_text(json.dumps([asdict(d) for d in debts], indent=2, ensure_ascii=False), encoding="utf-8")

    def _write_invariants(self, nexus: NexusEngine) -> None:
        lines = ["# ALIS NEXUS — Mined Invariants", "", "Rules inferred from observed behavior and endpoint capability.", ""]
        for inv in nexus.invariants:
            lines += [
                f"## {inv.name}",
                f"- id: `{inv.id}`",
                f"- category: `{inv.category}`",
                f"- severity if broken: **{inv.severity_if_broken}**",
                f"- confidence: `{inv.confidence}`",
                f"- endpoints: `{', '.join(inv.endpoints)}`",
                f"- rule: {inv.rule}",
                f"- expected denial: {inv.expected_denial}",
            ]
            if inv.blockers:
                lines.append(f"- blockers: {', '.join(inv.blockers)}")
            lines.append("")
        (self.out / "NEXUS_INVARIANTS.md").write_text("\n".join(lines), encoding="utf-8")

    def _write_exhibit(self, nexus: NexusEngine) -> None:
        s = nexus.to_dict()["summary"]
        top = sorted(nexus.hypotheses, key=lambda h: h.priority, reverse=True)[:10]
        lines = [
            "# ALIS NEXUS — Exhibit Core",
            "",
            "NEXUS is a reasoning and proof engine: it mines business invariants, generates proof contracts, and rejects noisy findings.",
            "",
            "## Summary",
            f"- requests: **{s['requests']}**",
            f"- objects: **{s['objects']}**",
            f"- endpoints: **{s['endpoints']}**",
            f"- invariants: **{s['invariants']}**",
            f"- hypotheses: **{s['hypotheses']}**",
            f"- coverage debt items: **{s['coverage_debt']}**",
            "",
            "## Top missions",
        ]
        for h in top:
            lines.append(f"- **{h.priority}** `{h.kind}` — `{h.method} {h.endpoint}`")
        lines += [
            "",
            "## Design promise",
            "NEXUS does not confirm bugs from HTTP 200 alone. It requires control evidence, attack evidence, expected denial, actual violation, and impact proof.",
        ]
        (self.out / "NEXUS_EXHIBIT.md").write_text("\n".join(lines), encoding="utf-8")
