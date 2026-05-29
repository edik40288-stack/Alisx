from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from alisx.core.loader import load_dir
from alisx.core.models import Role
from alisx.analyzers.capabilities import normalize_endpoint, classify_method, sensitive_paths
from alisx.analyzers.noise import is_public_reference_only
from alisx.nexus.attack_catalog import module_specs

HIGH_VALUE = ("graphql", "kyc", "account", "wallet", "transaction", "balance", "affiliate", "profile", "user", "session", "security", "referral", "activity", "deposit", "withdraw", "mfa", "pnl", "settings")
NOISE = ("/_next/", ".js", ".css", "/cdn/", "/cdn-cgi/", "/assets/", "/fonts/", "/rum")

@dataclass
class EndpointMatrix:
    endpoint: str
    methods: list[str] = field(default_factory=list)
    roles: list[str] = field(default_factory=list)
    statuses: dict[str, int] = field(default_factory=dict)
    method_class: str = "unknown"
    sensitive_paths: list[str] = field(default_factory=list)
    value_score: int = 0
    recommended_templates: list[str] = field(default_factory=list)
    reason: str = ""

@dataclass
class ModuleEffectiveness:
    module_id: str
    name: str
    mode: str
    enabled: bool
    executable: bool
    targets_seen: int = 0
    finding_count: int = 0
    suspect_count: int = 0
    confirmed_count: int = 0
    note: str = ""


def _load_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return None


def _enabled(flag: str, default: bool = True) -> bool:
    import os
    raw = os.getenv(flag)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _score_blob(url: str, body: Any, resp: Any) -> int:
    blob = (url + " " + json.dumps(body, default=str)[:4000] + " " + json.dumps(resp, default=str)[:8000]).lower()
    score = 0
    for t in HIGH_VALUE:
        if t in blob:
            score += 12
    paths = sensitive_paths(resp)
    if paths and not is_public_reference_only(paths):
        score += min(45, len(paths) * 6)
    if any(n in blob for n in NOISE):
        score -= 100
    return max(0, score)


def _templates_for(url: str, method: str, body: Any, resp: Any, roles: set[str]) -> list[str]:
    blob = (url + " " + json.dumps(body, default=str)[:3000] + " " + json.dumps(resp, default=str)[:5000]).lower()
    out: list[str] = ["auth_boundary", "bad_auth"]
    if len(roles) >= 2:
        out.append("cross_role_replay")
    if any(x in blob for x in ("user_id", "userid", "accountid", "wallet", "transaction", "kyc", "affiliate", "uuid")):
        out.append("cross_user_id_swap")
    if "graphql" in blob:
        out.extend(["graphql_read_boundary", "graphql_introspection"])
    if method.upper() == "GET" and "?" in url:
        out.extend(["hpp", "safe_query_drift"])
    if classify_method(method, body).value == "mutation":
        out.extend(["client_trust_probe", "mass_assignment_guarded"])
    if any(x in blob for x in ("status", "verified", "role", "owner", "commission", "fee_group")):
        out.append("state_role_gate")
    return list(dict.fromkeys(out))


def build_module_effectiveness(input_dir: str | Path = "data/input", reports_dir: str | Path = "data/reports", proofs_dir: str | Path = "data/proofs") -> dict[str, Any]:
    input_dir, reports_dir, proofs_dir = Path(input_dir), Path(reports_dir), Path(proofs_dir)
    reports_dir.mkdir(parents=True, exist_ok=True)
    envs = [e for e in load_dir(input_dir) if e.role in {Role.ATTACKER, Role.VICTIM}]

    grouped: dict[str, EndpointMatrix] = {}
    raw_roles: dict[str, set[str]] = {}
    for e in envs:
        ep = f"{e.method.upper()} {normalize_endpoint(e.url)}"
        raw_roles.setdefault(ep, set()).add(e.role.value)
        m = grouped.setdefault(ep, EndpointMatrix(endpoint=ep))
        if e.method.upper() not in m.methods: m.methods.append(e.method.upper())
        if e.role.value not in m.roles: m.roles.append(e.role.value)
        if e.status is not None: m.statuses[str(e.status)] = m.statuses.get(str(e.status), 0) + 1
        m.method_class = classify_method(e.method, e.body).value
        for p in sensitive_paths(e.response_body):
            if p not in m.sensitive_paths and len(m.sensitive_paths) < 30:
                m.sensitive_paths.append(p)
        m.value_score = max(m.value_score, _score_blob(e.url, e.body, e.response_body))

    matrices: list[EndpointMatrix] = []
    for ep, m in grouped.items():
        sample = next((e for e in envs if f"{e.method.upper()} {normalize_endpoint(e.url)}" == ep), None)
        if sample:
            m.recommended_templates = _templates_for(sample.url, sample.method, sample.body, sample.response_body, raw_roles.get(ep, set()))
            reasons = []
            if len(raw_roles.get(ep, set())) >= 2: reasons.append("seen in both attacker/victim")
            if m.sensitive_paths and not is_public_reference_only(m.sensitive_paths): reasons.append("returns sensitive-looking fields")
            if m.method_class == "mutation": reasons.append("mutation/state-changing flow")
            if any(h in ep.lower() for h in HIGH_VALUE): reasons.append("high-value business surface")
            m.reason = "; ".join(reasons) or "low signal"
        matrices.append(m)
    matrices.sort(key=lambda x: (x.value_score, len(x.roles), len(x.recommended_templates)), reverse=True)

    auto_attack = _load_json(reports_dir / "NEXUS_AUTO_ATTACK.json") or []
    module_counts: dict[str, dict[str, int]] = {}
    for item in auto_attack if isinstance(auto_attack, list) else []:
        tpl = str(item.get("template", "unknown"))
        d = module_counts.setdefault(tpl, {"findings": 0, "suspect": 0, "confirmed": 0})
        d["findings"] += 1
        verdict = str(item.get("verdict", ""))
        if verdict == "SUSPECT": d["suspect"] += 1
        if verdict.startswith("CONFIRMED"): d["confirmed"] += 1

    effects: list[ModuleEffectiveness] = []
    executable_ids = {"race_turbo", "graphql_introspection_burst", "hpp_param_pollution", "mass_assignment_hidden"}
    for spec in module_specs():
        c = module_counts.get(spec.id, {})
        target_hits = sum(1 for m in matrices if any(spec.id.split("_")[0] in t for t in m.recommended_templates))
        effects.append(ModuleEffectiveness(
            module_id=spec.id, name=spec.name, mode=spec.mode, enabled=_enabled(spec.env_flag, spec.default_enabled),
            executable=spec.id in executable_ids,
            targets_seen=target_hits, finding_count=c.get("findings", 0), suspect_count=c.get("suspect", 0), confirmed_count=c.get("confirmed", 0),
            note="auto-safe" if spec.id in executable_ids else "guided/passive: requires authorized manual proof gate"
        ))

    data = {"top_endpoints": [asdict(x) for x in matrices[:80]], "modules": [asdict(x) for x in effects]}
    (reports_dir / "MODULE_EFFECTIVENESS.json").write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")

    lines = ["# ALIS X — Module Effectiveness & Target Matrix", "", "This report shows what is actually enabled, what auto-executed, and where the bot should focus next.", "", "## Attack module reality"]
    for e in effects:
        lines += [f"### {e.name}", f"- id: `{e.module_id}`", f"- enabled: **{e.enabled}**", f"- mode: `{e.mode}`", f"- executable now: **{e.executable}**", f"- targets seen: **{e.targets_seen}**", f"- findings/suspect/confirmed: **{e.finding_count}/{e.suspect_count}/{e.confirmed_count}**", f"- note: {e.note}", ""]
    lines += ["## Top business targets", ""]
    for i, m in enumerate(matrices[:40], 1):
        lines += [f"### {i}. `{m.endpoint}` score={m.value_score}", f"- roles: `{', '.join(m.roles)}`", f"- statuses: `{m.statuses}`", f"- method_class: `{m.method_class}`", f"- reason: {m.reason}", f"- recommended templates: `{', '.join(m.recommended_templates)}`"]
        if m.sensitive_paths: lines.append(f"- sensitive paths sample: `{', '.join(m.sensitive_paths[:12])}`")
        lines.append("")
    (reports_dir / "MODULE_EFFECTIVENESS.md").write_text("\n".join(lines), encoding="utf-8")
    return data
