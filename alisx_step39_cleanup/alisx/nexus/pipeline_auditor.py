from __future__ import annotations

import json
import os
import re
import time
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from alisx.core.loader import load_dir
from alisx.core.models import Role
try:
    from alisx.nexus.graphql_smart import describe_graphql, collect_entity_values
except Exception:  # pragma: no cover - import safety for older bundles
    describe_graphql = None
    collect_entity_values = None

NOISE_RE = re.compile(r"(_next/static|/static/|\.js($|\?)|\.css($|\?)|\.png|\.jpg|\.jpeg|\.svg|\.ico|cdn-cgi/rum|analytics|sentry|rum|telemetry|charting_library|cointelegraph|countries|currencies)", re.I)
HIGH_VALUE_RE = re.compile(r"(graphql|kyc|session|security|settings|profile|wallet|account|transaction|affiliate|referral|billing|api.?key|developer|withdraw|deposit|customer|user.?management)", re.I)
PRIVATE_MARKER_RE = re.compile(r"(email|phone|mfa|kyc|balance|wallet|account|session|token|api[_-]?key|beneficiary|transaction|userId|user_id|customerId|customer_id|status|role|owner)", re.I)

TRUE = {"1", "true", "yes", "on"}


def _env_bool(name: str, default: bool = False) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in TRUE


def _endpoint_key(url: str) -> str:
    try:
        p = urlparse(url)
        path = re.sub(r"/[0-9a-fA-F]{8}-[0-9a-fA-F-]{27,36}", "/{uuid}", p.path)
        path = re.sub(r"/\d{5,}", "/{num}", path)
        return f"{p.netloc}{path}"
    except Exception:
        return url


def _family(url: str, body: Any = None) -> str:
    text = f"{url} {json.dumps(body, default=str, ensure_ascii=False)[:5000]}".lower()
    for fam in ["kyc", "session", "security", "wallet", "account", "transaction", "affiliate", "referral", "profile", "settings", "billing", "developer", "api_key", "withdraw", "deposit", "graphql"]:
        if fam.replace("_", "") in text.replace("_", ""):
            return fam
    return "business"


@dataclass
class PipelineAudit:
    request_count: int = 0
    roles: dict[str, int] = field(default_factory=dict)
    graphql_count: int = 0
    graphql_reads: int = 0
    graphql_guarded: int = 0
    high_value_count: int = 0
    noise_count: int = 0
    paired_endpoint_count: int = 0
    unpaired_high_value: list[str] = field(default_factory=list)
    top_families: dict[str, int] = field(default_factory=dict)
    top_domains: dict[str, int] = field(default_factory=dict)
    likely_private_markers: list[str] = field(default_factory=list)
    entity_candidates: int = 0
    blockers: list[str] = field(default_factory=list)
    next_actions: list[str] = field(default_factory=list)
    report_health: dict[str, str] = field(default_factory=dict)
    stage_graph_health: dict[str, str] = field(default_factory=dict)
    module_registry_health: dict[str, Any] = field(default_factory=dict)
    memory_health: dict[str, Any] = field(default_factory=dict)
    duplicate_signals: dict[str, int] = field(default_factory=dict)
    orphan_reports: list[str] = field(default_factory=list)
    stale_reports: list[str] = field(default_factory=list)
    readiness: str = "UNKNOWN"
    next_best_action: str = ""


def build_pipeline_audit(input_dir: str | Path = "data/input", reports_dir: str | Path = "data/reports") -> PipelineAudit:
    input_dir = Path(input_dir)
    reports_dir = Path(reports_dir)
    reports_dir.mkdir(parents=True, exist_ok=True)
    reqs = load_dir(input_dir)
    audit = PipelineAudit(request_count=len(reqs))
    roles = Counter(r.role.value if hasattr(r.role, "value") else str(r.role) for r in reqs)
    audit.roles = dict(roles)
    fams = Counter()
    domains = Counter()
    paired: dict[str, set[str]] = defaultdict(set)
    unpaired_hv: list[str] = []
    markers = Counter()
    entity_values: set[str] = set()

    for r in reqs:
        low = r.url.lower()
        key = _endpoint_key(r.url)
        paired[key].add(r.role.value if hasattr(r.role, "value") else str(r.role))
        try:
            domains[urlparse(r.url).netloc] += 1
        except Exception:
            pass
        if NOISE_RE.search(r.url):
            audit.noise_count += 1
        if HIGH_VALUE_RE.search(r.url) or (r.method == "POST" and "graphql" in low):
            audit.high_value_count += 1
        fams[_family(r.url, r.body)] += 1
        blob = json.dumps({"body": r.body, "response": r.response_body}, default=str, ensure_ascii=False)[:50000]
        for m in PRIVATE_MARKER_RE.findall(blob):
            markers[m.lower()] += 1
        if collect_entity_values:
            try:
                entity_values.update(collect_entity_values(r.body, r.response_body))
            except Exception:
                pass
        if "graphql" in low or (r.method == "POST" and r.body is not None and "query" in json.dumps(r.body, default=str)[:1000].lower()):
            audit.graphql_count += 1
            if describe_graphql:
                try:
                    op = describe_graphql(r.body)
                    if op.kind == "query":
                        audit.graphql_reads += 1
                    else:
                        audit.graphql_guarded += 1
                except Exception:
                    pass

    for key, rs in paired.items():
        if "attacker" in rs and "victim" in rs:
            audit.paired_endpoint_count += 1
    for r in reqs:
        key = _endpoint_key(r.url)
        if (HIGH_VALUE_RE.search(r.url) or "graphql" in r.url.lower()) and not ({"attacker", "victim"} <= paired.get(key, set())):
            if key not in unpaired_hv and len(unpaired_hv) < 20:
                unpaired_hv.append(key)
    audit.unpaired_high_value = unpaired_hv
    audit.top_families = dict(fams.most_common(12))
    audit.top_domains = dict(domains.most_common(12))
    audit.likely_private_markers = [k for k, _ in markers.most_common(30)]
    audit.entity_candidates = len(entity_values)

    if audit.request_count == 0:
        audit.blockers.append("NO_CAPTURED_REQUESTS")
        audit.next_actions.append("Run attach capture with both logged-in browsers and --keep-secrets.")
    if roles.get("attacker", 0) == 0 or roles.get("victim", 0) == 0:
        audit.blockers.append("MISSING_ATTACKER_OR_VICTIM_ROLE")
        audit.next_actions.append("Capture the same high-value flows in both attacker and victim sessions.")
    if audit.paired_endpoint_count < 3:
        audit.blockers.append("LOW_PAIRED_ENDPOINT_COVERAGE")
        audit.next_actions.append("Open the same pages/actions in both accounts: settings, wallet, activity, KYC, affiliate, sessions.")
    if audit.graphql_count and audit.graphql_reads == 0:
        audit.blockers.append("GRAPHQL_PRESENT_BUT_NO_READS_CLASSIFIED")
        audit.next_actions.append("Check GRAPHQL_OPERATION_INVENTORY; persisted queries may need operationName-based grouping.")
    noise_ratio = (audit.noise_count / audit.request_count) if audit.request_count else 0
    if noise_ratio > 0.45:
        audit.blockers.append("HIGH_NOISE_RATIO")
        audit.next_actions.append("Reduce static/news/public routes or rely on high-value filters before ownership checks.")
    if audit.high_value_count == 0:
        audit.blockers.append("NO_HIGH_VALUE_SURFACE")
        audit.next_actions.append("Click deeper authenticated flows; public landing pages are not enough.")
    if not audit.next_actions:
        audit.next_actions.append("Coverage is usable. Continue with impact-chain-first execution and inspect IMPACT_CHAINS.md.")

    for name in [
        "NEXUS_PLAN.md", "GRAPHQL_OPERATION_INVENTORY.md", "PRECISION_HUNTER.md", "GUIDED_THINKING_CASES.md",
        "CHAIN_BUILDER.md", "IMPACT_CHAINS.md", "EVIDENCE_CHAIN_EXECUTOR.md", "NEXUS_AUTO_ATTACK.md", "PROOF_INDEX.md",
        "LIVING_CONTEXT.md", "ORGANISM_ARCHITECT.md", "ORGANISM_TASK_QUEUE.json", "SAFE_CONFIRMATION_BOUNDARY.md",
        "STRATEGIC_MEMORY.md", "UNIFIED_MEMORY.md", "CONTROL_BRAIN.md", "MODULE_REGISTRY.md",
        "ADAPTIVE_NOISE_SUPPRESSION.md", "BOUNDARY_LADDER.md", "POST_CAPTURE_QUALITY_GATE.md",
    ]:
        path = (Path("data/proofs") / name) if name == "PROOF_INDEX.md" else (reports_dir / name)
        audit.report_health[name] = "OK" if path.exists() else "MISSING"

    # V2 organism health: static registry, memory coverage, duplicate signals, report freshness.
    try:
        from alisx.nexus.module_registry import write_module_registry_report, STAGE_ORDER, expected_reports
        registry = write_module_registry_report(reports_dir, project_root=Path(__file__).resolve().parents[2])
        audit.module_registry_health = {
            "canonical_count": registry.get("canonical_count", 0),
            "nexus_py_modules": registry.get("nexus_py_modules", 0),
            "legacy_or_experimental": registry.get("legacy_or_experimental", {}),
            "orphan_modules": registry.get("orphan_modules", []),
        }
        audit.stage_graph_health = {stage: "DEFINED" for stage in STAGE_ORDER}
        produced = set()
        for path in reports_dir.glob("*.json"):
            produced.add(path.name)
        expected = set(expected_reports())
        audit.orphan_reports = sorted([x for x in produced if x not in expected and not x.startswith(("FULL_AUTO", "PIPELINE_AUDIT"))])[:80]
    except Exception as exc:
        audit.module_registry_health = {"error": f"{type(exc).__name__}: {exc}"}

    try:
        from alisx.nexus.unified_memory import run_unified_memory
        mem = run_unified_memory(input_dir=input_dir, reports_dir=reports_dir)
        audit.memory_health = {
            "endpoint_count": mem.endpoint_count,
            "checked_count": mem.checked_count,
            "not_checked_count": mem.not_checked_count,
            "duplicate_rows": mem.duplicate_rows,
            "next_best_actions": mem.next_best_actions[:8],
        }
        if mem.duplicate_rows:
            audit.duplicate_signals["report_row_duplicates"] = mem.duplicate_rows
        audit.stale_reports = mem.stale_reports[:50]
    except Exception as exc:
        audit.memory_health = {"error": f"{type(exc).__name__}: {exc}"}

    try:
        gql_data = json.loads((reports_dir / "GRAPHQL_OPERATION_INVENTORY.json").read_text(encoding="utf-8")) if (reports_dir / "GRAPHQL_OPERATION_INVENTORY.json").exists() else []
        if isinstance(gql_data, list) and gql_data:
            unknown = 0; classified = 0; sensitive = 0
            for row in gql_data:
                if not isinstance(row, dict):
                    continue
                risks = row.get("risk_buckets") or row.get("risks") or []
                if not risks or all(str(x).lower() in {"unknown", "unknown_guarded"} for x in risks):
                    unknown += 1
                else:
                    classified += 1
                if str(row.get("sensitivity") or "low") != "low":
                    sensitive += 1
            audit.duplicate_signals["graphql_unknown_ops"] = unknown
            audit.duplicate_signals["graphql_classified_ops"] = classified
            audit.duplicate_signals["graphql_sensitive_ops"] = sensitive
            if unknown > classified and audit.graphql_count:
                audit.blockers.append("GRAPHQL_CLASSIFICATION_WEAK")
                audit.next_actions.append("Improve operationName/domain/sensitivity classification before trusting GraphQL planning.")
    except Exception:
        pass

    try:
        pcq = json.loads((reports_dir / "POST_CAPTURE_QUALITY_GATE.json").read_text(encoding="utf-8")) if (reports_dir / "POST_CAPTURE_QUALITY_GATE.json").exists() else {}
        if isinstance(pcq, dict) and pcq.get("verdict") in {"NOT_READY_FIX_BLOCKERS", "WEAK_RUN_REPAIR_REQUIRED"}:
            audit.blockers.append("POST_CAPTURE_GATE_NOT_READY")
            audit.next_actions.extend([str(x) for x in pcq.get("next_actions", [])[:5]])
    except Exception:
        pass

    if audit.request_count == 0:
        audit.readiness = "NEED_CAPTURE"
        audit.next_best_action = "Capture attacker+victim traffic, then rerun pipeline-audit before hunters."
    elif roles.get("attacker", 0) == 0 or roles.get("victim", 0) == 0:
        audit.readiness = "NEED_DUAL_ROLE_CAPTURE"
        audit.next_best_action = "Capture the same authenticated flows under attacker and victim roles."
    elif audit.paired_endpoint_count < 3:
        audit.readiness = "NEED_PAIRING"
        audit.next_best_action = "Pair high-value flows first; do not rely on unpaired single-role evidence."
    elif audit.memory_health.get("not_checked_count", 0):
        audit.readiness = "READY_FOR_FOCUSED_HUNT"
        audit.next_best_action = "Use UNIFIED_MEMORY unchecked high-value endpoints to drive focused verification."
    else:
        audit.readiness = "READY_FOR_BOUNDARY_HUNT"
        audit.next_best_action = "Proceed to organism task queue and safe confirmation boundary closure."
    return audit


def write_pipeline_audit(audit: PipelineAudit, reports_dir: str | Path = "data/reports") -> None:
    reports_dir = Path(reports_dir)
    reports_dir.mkdir(parents=True, exist_ok=True)
    data = asdict(audit)
    data["generated_at"] = time.time()
    (reports_dir / "PIPELINE_AUDIT.json").write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    lines = [
        "# ALIS X — Pipeline Audit",
        "",
        "This report checks whether the next stage has enough paired evidence to build chains instead of isolated checks.",
        "",
        f"- requests: **{audit.request_count}**",
        f"- roles: `{audit.roles}`",
        f"- GraphQL: **{audit.graphql_count}** reads=**{audit.graphql_reads}** guarded=**{audit.graphql_guarded}**",
        f"- high_value_requests: **{audit.high_value_count}**",
        f"- noise_requests: **{audit.noise_count}**",
        f"- paired_endpoint_count: **{audit.paired_endpoint_count}**",
        f"- entity_candidates: **{audit.entity_candidates}**",
        f"- readiness: **{audit.readiness}**",
        f"- next_best_action: {audit.next_best_action}",
        "",
        "## Blockers",
    ]
    if audit.blockers:
        for b in audit.blockers:
            lines.append(f"- `{b}`")
    else:
        lines.append("- none")
    lines += ["", "## Next actions"]
    for a in audit.next_actions:
        lines.append(f"- {a}")
    lines += ["", "## Top families"]
    for k, v in audit.top_families.items():
        lines.append(f"- `{k}`: {v}")
    lines += ["", "## Unpaired high-value endpoints"]
    if audit.unpaired_high_value:
        for e in audit.unpaired_high_value:
            lines.append(f"- `{e}`")
    else:
        lines.append("- none")
    lines += ["", "## Likely private markers"]
    lines.append(", ".join(f"`{m}`" for m in audit.likely_private_markers[:30]) or "none")
    lines += ["", "## Memory health"]
    if audit.memory_health:
        for k, v in audit.memory_health.items():
            lines.append(f"- `{k}`: {v}")
    else:
        lines.append("- none")
    lines += ["", "## Module registry health"]
    if audit.module_registry_health:
        for k, v in audit.module_registry_health.items():
            lines.append(f"- `{k}`: {v}")
    else:
        lines.append("- none")
    lines += ["", "## Duplicate signals"]
    if audit.duplicate_signals:
        for k, v in audit.duplicate_signals.items():
            lines.append(f"- `{k}`: {v}")
    else:
        lines.append("- none")
    lines += ["", "## Orphan reports"]
    lines += [f"- `{x}`" for x in audit.orphan_reports[:50]] or ["- none"]
    lines += ["", "## Stale reports"]
    lines += [f"- `{x}`" for x in audit.stale_reports[:50]] or ["- none"]
    lines += ["", "## Report health"]
    for k, v in audit.report_health.items():
        lines.append(f"- `{k}`: {v}")
    (reports_dir / "PIPELINE_AUDIT.md").write_text("\n".join(lines), encoding="utf-8")


def run_pipeline_auditor(input_dir: str | Path = "data/input", reports_dir: str | Path = "data/reports") -> PipelineAudit:
    audit = build_pipeline_audit(input_dir, reports_dir)
    write_pipeline_audit(audit, reports_dir)
    return audit

# --- Stage 8 final truth auditor helpers ---
def audit_pipeline_truth(stage_outputs: dict[str, object] | None = None) -> dict[str, object]:
    """Counter/evidence integrity audit between major stages."""
    import json as _json, re as _re
    stage_outputs=stage_outputs or {}
    rows=[]; lost=[]; examples=[]; mismatch=0
    for name,data in stage_outputs.items():
        seq=[]
        if isinstance(data,list): seq=data
        elif isinstance(data,dict):
            for k in ('rows','results','items','execution_results','replay_results','proofs','decisions'):
                if isinstance(data.get(k),list): seq=data[k]; break
            if not seq and data: seq=[data]
        count=len(seq)
        refs=sum(len(r.get('evidence_refs') or r.get('refs') or []) for r in seq if isinstance(r,dict))
        blob=_json.dumps(seq,ensure_ascii=False,default=str)
        ex=len(_re.findall(r'example\.com|seed|demo|dummy|mock',blob,_re.I))
        if count and refs==0 and name.lower() in {'proof','decision','final','execution'}:
            lost.append(name); mismatch+=1
        if ex: examples.append({'stage':name,'count':ex}); mismatch+=ex
        rows.append({'stage':name,'count':count,'evidence_refs':refs,'example_routes':ex})
    return {'rows':rows,'pipeline_truth_mismatch':mismatch,'lost_evidence_stages':lost,'example_routes':sum(x['count'] for x in examples),'example_route_stages':examples}
