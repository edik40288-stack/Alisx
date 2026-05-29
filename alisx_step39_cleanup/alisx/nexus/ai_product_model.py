from __future__ import annotations

import json
import os
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from alisx.nexus.ai_advisor import DeepSeekClient, _redact_text


def _on(name: str, default: str = "true") -> bool:
    return os.getenv(name, default).strip().lower() in {"1", "true", "yes", "on"}


def _load(path: Path, default: Any) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return default


@dataclass
class ProductZone:
    zone: str
    importance: int
    observed: bool
    evidence: list[str] = field(default_factory=list)
    reasoning: str = ""


@dataclass
class AIProductModelResult:
    model_used: bool
    model_error: str
    platform_type: str
    product_summary: str
    zones: list[ProductZone]
    strategic_hypotheses: list[dict[str, Any]]
    capture_gaps: list[str]


class AIProductModel:
    """Product-level model that turns endpoint evidence into a business map.

    DeepSeek is used as an optional senior-review layer. If it fails, a local
    deterministic model remains available, so first run cannot break on AI.
    """

    def __init__(self, input_dir: str | Path = "data/input", reports_dir: str | Path = "data/reports") -> None:
        self.input_dir = Path(input_dir); self.reports_dir = Path(reports_dir); self.reports_dir.mkdir(parents=True, exist_ok=True)
        self.client = DeepSeekClient()
        self.allow_network = _on("ALISX_AI_PRODUCT_MODEL_ALLOW_NETWORK", os.getenv("ALISX_AI_REASONING_ALLOW_NETWORK", "true"))

    def run(self) -> AIProductModelResult:
        ti = _load(self.reports_dir / "TARGET_INTELLIGENCE.json", {})
        matrix = _load(self.reports_dir / "ACCOUNT_STATE_MATRIX.json", {})
        scenarios = _load(self.reports_dir / "DEEP_SCENARIO_LIBRARY.json", {})
        zones = self.local_zones(ti, matrix)
        product_summary = f"Detected {ti.get('platform_type','unknown')} platform with focus zones: {', '.join(ti.get('focus_zones', [])[:8])}."
        hypotheses = self.local_hypotheses(ti, matrix, scenarios)
        capture_gaps = list(dict.fromkeys((ti.get("capture_requirements") or []) + (matrix.get("recommended_capture_plan") or [])[:6]))
        model_used = False; model_error = ""
        if _on("ALISX_AI_PRODUCT_MODEL", "true") and self.allow_network and self.client.enabled:
            try:
                ai = self.call_model(ti, matrix, scenarios)
                if ai.get("product_summary"):
                    product_summary = str(ai.get("product_summary"))[:2000]
                for h in ai.get("strategic_hypotheses", [])[:20]:
                    if isinstance(h, dict):
                        hypotheses.append(h)
                for g in ai.get("capture_gaps", [])[:20]:
                    if isinstance(g, str):
                        capture_gaps.append(g)
                model_used = True
            except Exception as exc:
                model_error = str(exc)[:700]
        result = AIProductModelResult(model_used, model_error, ti.get("platform_type", "unknown"), product_summary, zones, hypotheses[:80], list(dict.fromkeys(capture_gaps))[:20])
        self.write(result)
        return result

    def local_zones(self, ti: dict[str, Any], matrix: dict[str, Any]) -> list[ProductZone]:
        paired = set(matrix.get("paired_families") or [])
        zones = []
        for i, z in enumerate(ti.get("focus_zones") or []):
            family = z.replace(" ", "_").replace("/", "_").lower()
            observed = any(family.split("_")[0] in p for p in paired)
            zones.append(ProductZone(zone=z, importance=max(10, 100 - i * 5), observed=observed, evidence=list(paired)[:8], reasoning="High-value target zone derived from platform intelligence."))
        return zones[:25]

    def local_hypotheses(self, ti: dict[str, Any], matrix: dict[str, Any], scenarios: dict[str, Any]) -> list[dict[str, Any]]:
        out = []
        for s in (scenarios.get("scenarios") or [])[:30]:
            out.append({
                "hypothesis_id": f"product_{s.get('scenario_id')}",
                "title": s.get("title"),
                "priority": s.get("priority", 50),
                "why": "Scenario matches detected platform type and available state matrix.",
                "needs": s.get("required_states", []),
                "proof_contract": s.get("proof_contract", {}),
            })
        return out

    def call_model(self, ti: dict[str, Any], matrix: dict[str, Any], scenarios: dict[str, Any]) -> dict[str, Any]:
        prompt = _redact_text(json.dumps({
            "task": "Build a product-level security model for authorized bug bounty testing. Output JSON only.",
            "rules": ["No destructive exploitation", "No credential theft", "Use only observed evidence", "Prefer proof-chain hypotheses with capture gaps"],
            "target_intelligence": ti,
            "account_state_matrix": matrix,
            "deep_scenarios": scenarios,
            "output_schema": {"product_summary": "string", "strategic_hypotheses": ["dict"], "capture_gaps": ["string"]},
        }, ensure_ascii=False, default=str), 50000)
        data = self.client.chat_json(system="You are a senior AppSec product-model reviewer. Return JSON only.", user=prompt)
        if isinstance(data, dict):
            return data
        return {}

    def write(self, res: AIProductModelResult) -> None:
        (self.reports_dir / "AI_PRODUCT_MODEL.json").write_text(json.dumps(asdict(res), indent=2, ensure_ascii=False), encoding="utf-8")
        lines = ["# ALIS X — AI Product Model", "", f"- platform_type: **{res.platform_type}**", f"- model_used: **{res.model_used}**"]
        if res.model_error:
            lines.append(f"- model_error: `{res.model_error}`")
        lines += ["", "## Product summary", res.product_summary, "", "## Zones"]
        for z in res.zones:
            lines += [f"### {z.zone}", f"- importance: **{z.importance}**", f"- observed: **{z.observed}**", f"- reasoning: {z.reasoning}", ""]
        lines += ["", "## Strategic hypotheses"]
        for h in res.strategic_hypotheses[:30]:
            lines += [f"- **{h.get('title','hypothesis')}** priority={h.get('priority')} needs={h.get('needs', [])}"]
        if res.capture_gaps:
            lines += ["", "## Capture gaps"] + [f"- {g}" for g in res.capture_gaps]
        (self.reports_dir / "AI_PRODUCT_MODEL.md").write_text("\n".join(lines), encoding="utf-8")


def run_ai_product_model(input_dir: str | Path = "data/input", reports_dir: str | Path = "data/reports") -> AIProductModelResult:
    return AIProductModel(input_dir, reports_dir).run()
