from __future__ import annotations

import json
import os
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

UUID_RE = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.I)
EMAIL_RE = re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.I)
STATIC_RE = re.compile(r"(?i)(/_next/|/static/|/cdn/|\.js$|\.css$|\.png$|\.jpg$|\.svg$|\.ico$|cdn-cgi|charting_library|third-party/news)")
HIGH_VALUE_RE = re.compile(r"(?i)(graphql|kyc|wallet|account|transaction|session|security|mfa|affiliate|referral|api.?key|billing|payment|deposit|withdraw|profile|settings|customer|user.?management)")
STATE_RE = re.compile(r"(?i)(pending|approved|rejected|verified|unverified|enabled|disabled|active|inactive|created|deleted|locked|completed|cancelled|mfa|kyc|session|status)")
SENSITIVE_RE = re.compile(r"(?i)(email|phone|balance|amount|fee|wallet|kyc|mfa|session|token|secret|api.?key|beneficiary|routing|account_number|address|transaction|payment|user.?id|customer.?id|owner|status)")
PUBLIC_REFERENCE_RE = re.compile(r"(?i)(country|countries|currency|currencies|instrument|instruments|fees|terms|privacy|news|whitepaper|market-trading-rules|careers|about)")


def _read_json(path: Path, default: Any) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8", errors="ignore"))
    except Exception:
        return default


def _dump_text(obj: Any, limit: int = 60000) -> str:
    try:
        return json.dumps(obj, ensure_ascii=False, default=str)[:limit]
    except Exception:
        return str(obj)[:limit]


def _endpoint(raw: dict[str, Any]) -> str:
    req = raw.get("request", raw)
    return str(req.get("url") or raw.get("url") or "")


def _method(raw: dict[str, Any]) -> str:
    req = raw.get("request", raw)
    return str(req.get("method") or raw.get("method") or "GET").upper()


def _role_from_path(path: Path) -> str:
    s = path.name.lower()
    if "attacker" in s:
        return "attacker"
    if "victim" in s:
        return "victim"
    return "unknown"


def _body(raw: dict[str, Any]) -> Any:
    req = raw.get("request", raw)
    return req.get("body") or req.get("postData") or raw.get("body") or raw.get("postData")


def _response(raw: dict[str, Any]) -> Any:
    res = raw.get("response", {}) if isinstance(raw.get("response"), dict) else {}
    return res.get("body") or res.get("content") or raw.get("response_body") or raw.get("body") or ""


def _path_family(url: str, body_blob: str = "") -> str:
    text = f"{url} {body_blob}".lower()
    ordered = [
        ("identity_security", ["session", "security", "mfa", "usermanagement", "validate", "login", "oauth"]),
        ("kyc_customer", ["kyc", "customer", "verification", "identity"]),
        ("wallet_payments", ["wallet", "balance", "payment", "deposit", "withdraw", "transaction", "beneficiary", "routing"]),
        ("affiliate_referral", ["affiliate", "referral", "commission", "slug"]),
        ("developer_api", ["api key", "api_keys", "apikey", "developer", "token"]),
        ("profile_privacy", ["profile", "settings", "privacy", "notification", "email", "phone"]),
        ("graphql_surface", ["graphql"]),
    ]
    for fam, keys in ordered:
        if any(k in text for k in keys):
            return fam
    return "general_business"


def _json_body(body: Any) -> Any:
    if isinstance(body, (dict, list)):
        return body
    if isinstance(body, str):
        try:
            return json.loads(body)
        except Exception:
            return body
    return body


def _walk(obj: Any, prefix: str = "") -> list[tuple[str, Any]]:
    out: list[tuple[str, Any]] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            p = f"{prefix}.{k}" if prefix else str(k)
            out.append((p, v))
            out.extend(_walk(v, p))
    elif isinstance(obj, list):
        for i, v in enumerate(obj[:50]):
            p = f"{prefix}[{i}]" if prefix else f"[{i}]"
            out.append((p, v))
            out.extend(_walk(v, p))
    return out


@dataclass
class SemanticFinding:
    path: str
    kind: str
    sensitivity: int
    reason: str
    sample: str = ""


@dataclass
class ChainStep:
    stage: str
    role: str
    method: str
    endpoint: str
    contract: str
    expected: str
    evidence_needed: list[str] = field(default_factory=list)


@dataclass
class HighOrderChain:
    chain_id: str
    family: str
    score: int
    status: str
    story: str
    weak_signal: str
    impact_hypothesis: str
    endpoints: list[str]
    roles: list[str]
    entity_refs: list[str]
    semantic_findings: list[SemanticFinding]
    state_markers: list[str]
    blockers: list[str]
    steps: list[ChainStep]


class HighOrderBusinessLogic:
    """Four-layer reasoning upgrade: semantic understanding, cross-endpoint chains,
    state-machine reasoning and business impact synthesis.

    This module is deliberately proof-oriented and safe. It does not create
    destructive exploit payloads. It turns weak signals into ordered evidence
    chains that later modules can validate with existing read-only/safety gates.
    """

    def __init__(self, input_dir: str | Path = "data/input", reports_dir: str | Path = "data/reports"):
        self.input_dir = Path(input_dir)
        self.reports_dir = Path(reports_dir)
        self.reports_dir.mkdir(parents=True, exist_ok=True)

    def run(self, top: int | None = None) -> list[HighOrderChain]:
        top = top or int(os.getenv("ALISX_HIGH_ORDER_TOP", "80"))
        records = self._load_records()
        semantic = self._semantic_index(records)
        grouped = self._cross_endpoint_group(records, semantic)
        chains = self._build_stateful_business_chains(grouped)
        chains.sort(key=lambda c: c.score, reverse=True)
        chains = chains[:top]
        self._write_reports(chains, semantic, records)
        return chains

    def _load_records(self) -> list[dict[str, Any]]:
        records: list[dict[str, Any]] = []
        for p in sorted(self.input_dir.rglob("*.json")):
            raw = _read_json(p, None)
            if not isinstance(raw, dict):
                continue
            url = _endpoint(raw)
            if not url or STATIC_RE.search(url):
                continue
            blob = _dump_text(raw, 50000)
            if not HIGH_VALUE_RE.search(url) and not HIGH_VALUE_RE.search(blob):
                continue
            rec = {
                "file": str(p),
                "role": _role_from_path(p),
                "method": _method(raw),
                "url": url,
                "family": _path_family(url, blob),
                "body": _json_body(_body(raw)),
                "response": _response(raw),
                "status": (raw.get("response") or {}).get("status") if isinstance(raw.get("response"), dict) else raw.get("status"),
                "uuids": sorted(set(UUID_RE.findall(blob)))[:40],
                "emails": sorted(set(EMAIL_RE.findall(blob)))[:12],
                "state_markers": sorted(set(m.group(0).lower() for m in STATE_RE.finditer(blob)))[:40],
            }
            records.append(rec)
        return records

    def _semantic_index(self, records: list[dict[str, Any]]) -> dict[str, list[SemanticFinding]]:
        index: dict[str, list[SemanticFinding]] = {}
        for rec in records:
            findings: list[SemanticFinding] = []
            for root_name, obj in (("body", rec.get("body")), ("response", rec.get("response"))):
                parsed = _json_body(obj)
                if isinstance(parsed, str):
                    try:
                        parsed = json.loads(parsed)
                    except Exception:
                        parsed = {"text": parsed[:5000]}
                for path, value in _walk(parsed):
                    path_l = path.lower()
                    val_s = str(value)[:160]
                    sens = 0; reason = ""
                    if SENSITIVE_RE.search(path_l):
                        sens += 30; reason += "sensitive_path "
                    if EMAIL_RE.search(val_s):
                        sens += 35; reason += "email_marker "
                    if UUID_RE.search(val_s) and any(k in path_l for k in ("user", "owner", "customer", "account", "kyc", "session")):
                        sens += 30; reason += "owner_uuid "
                    if STATE_RE.search(path_l) or STATE_RE.search(val_s):
                        sens += 15; reason += "state_marker "
                    if PUBLIC_REFERENCE_RE.search(path_l):
                        sens -= 25; reason += "public_reference_penalty "
                    if sens >= 20:
                        kind = "private_marker" if sens >= 45 else "business_marker"
                        findings.append(SemanticFinding(f"{root_name}.{path}", kind, max(0, min(100, sens)), reason.strip(), val_s))
            # cap but keep the most important fields
            findings.sort(key=lambda f: f.sensitivity, reverse=True)
            index[rec["file"]] = findings[:40]
        return index

    def _cross_endpoint_group(self, records: list[dict[str, Any]], semantic: dict[str, list[SemanticFinding]]) -> dict[str, dict[str, Any]]:
        groups: dict[str, dict[str, Any]] = {}
        for rec in records:
            fam = rec["family"]
            g = groups.setdefault(fam, {"family": fam, "records": [], "roles": set(), "endpoints": set(), "refs": set(), "emails": set(), "states": set(), "semantic": []})
            g["records"].append(rec)
            g["roles"].add(rec["role"])
            g["endpoints"].add(rec["url"])
            g["refs"].update(r for r in rec.get("uuids", []) if not str(r).startswith("data:image"))
            g["emails"].update(rec.get("emails", []))
            g["states"].update(rec.get("state_markers", []))
            g["semantic"].extend(semantic.get(rec["file"], []))
        return groups

    def _build_stateful_business_chains(self, groups: dict[str, dict[str, Any]]) -> list[HighOrderChain]:
        chains: list[HighOrderChain] = []
        for idx, g in enumerate(groups.values(), 1):
            semantic: list[SemanticFinding] = sorted(g["semantic"], key=lambda f: f.sensitivity, reverse=True)[:30]
            endpoints = sorted(e for e in g["endpoints"] if not STATIC_RE.search(e))[:20]
            roles = sorted(r for r in g["roles"] if r != "unknown") or ["attacker"]
            refs = sorted(g["refs"])[:40]
            states = sorted(g["states"])[:40]
            score = 20
            score += min(25, len(semantic) * 3)
            score += 15 if len(roles) >= 2 else 0
            score += min(20, len(refs) * 2)
            score += min(15, len(states) * 2)
            score += 15 if any(HIGH_VALUE_RE.search(e) for e in endpoints) else 0
            score = min(100, score)
            blockers: list[str] = []
            if len(roles) < 2:
                blockers.append("missing paired attacker/victim flow for this family")
            if not refs and g["family"] not in {"profile_privacy", "wallet_payments"}:
                blockers.append("no stable business object reference extracted")
            if not semantic:
                blockers.append("no strong private/business semantic marker captured")
            status = "READY_FOR_EVIDENCE_CHAIN" if score >= 65 and not blockers else "NEEDS_CAPTURE_PAIRING" if blockers else "LOW_SIGNAL"
            chain_id = f"hob_{g['family']}_{idx:03d}"
            story = self._story(g["family"], endpoints, semantic, states)
            steps = self._steps(chain_id, g["family"], endpoints, roles, bool(refs), bool(semantic), bool(states))
            chains.append(HighOrderChain(
                chain_id=chain_id,
                family=g["family"],
                score=score,
                status=status,
                story=story,
                weak_signal=self._weak_signal(g["family"], refs, semantic, states),
                impact_hypothesis=self._impact_goal(g["family"]),
                endpoints=endpoints,
                roles=roles,
                entity_refs=refs,
                semantic_findings=semantic,
                state_markers=states,
                blockers=blockers,
                steps=steps,
            ))
        return chains

    def _story(self, fam: str, endpoints: list[str], semantic: list[SemanticFinding], states: list[str]) -> str:
        marker = semantic[0].path if semantic else "no strong marker yet"
        return f"{fam}: connect captured endpoint(s) into a proof chain. Start from replayable control, then test boundary, then bridge object/state markers, then read back minimal impact. Strongest marker: {marker}; states: {', '.join(states[:5]) or 'none'}."

    def _weak_signal(self, fam: str, refs: list[str], semantic: list[SemanticFinding], states: list[str]) -> str:
        bits = []
        if refs: bits.append(f"object_refs={len(refs)}")
        if semantic: bits.append(f"semantic_markers={len(semantic)}")
        if states: bits.append(f"state_markers={len(states)}")
        return f"{fam} weak signal: " + (", ".join(bits) if bits else "endpoint family observed but needs richer capture")

    def _impact_goal(self, fam: str) -> str:
        goals = {
            "identity_security": "prove session/security boundary holds across roles and stale state without exposing another user security marker",
            "kyc_customer": "prove customer/KYC object is scoped to the authenticated owner and cannot be read through ID/state drift",
            "wallet_payments": "prove wallet/payment summaries and transaction readbacks stay scoped to current user/account",
            "affiliate_referral": "prove affiliate profile/referral/commission objects cannot be bridged across users through slug/id drift",
            "developer_api": "prove API-key/developer surfaces do not disclose keys, scopes or another account metadata",
            "profile_privacy": "prove profile/privacy/notification fields stay scoped and do not overfetch hidden private data",
            "graphql_surface": "prove GraphQL variables/fields are scoped at operation level, not just endpoint level",
        }
        return goals.get(fam, "prove captured business object remains scoped to the current role and state")

    def _steps(self, cid: str, fam: str, endpoints: list[str], roles: list[str], has_refs: bool, has_semantic: bool, has_state: bool) -> list[ChainStep]:
        target = endpoints[0] if endpoints else ""
        method = "POST" if "graphql" in target.lower() else "GET"
        role = roles[0] if roles else "attacker"
        steps = [
            ChainStep("baseline_control", role, method, target, "original_replay_semantic_shape", "same status and same business/private marker shape", ["control_status", "control_semantic_markers"]),
            ChainStep("auth_boundary", role, method, target, "no_auth_bad_auth_semantic_diff", "deny/sanitize/public-only", ["anonymous_response", "bad_auth_response", "semantic_diff"]),
        ]
        if len(roles) >= 2:
            steps.append(ChainStep("paired_role_control", "attacker+victim", method, target, "paired_marker_extraction", "separate attacker/victim unique markers", ["attacker_control", "victim_control", "unique_markers"]))
        if has_refs:
            steps.append(ChainStep("ownership_bridge", role, method, target, "entity_ref_substitution_readonly", "403/404/current-user-only", ["substituted_ref", "readback_marker", "owner_proof"]))
        if has_state:
            steps.append(ChainStep("state_machine_boundary", role, method, target, "state_transition_or_stale_state_readonly", "monotonic authorized state only", ["before_state", "candidate_state", "after_readback"]))
        if "graphql" in target.lower() or fam == "graphql_surface":
            steps.append(ChainStep("graphql_operation_boundary", role, "POST", target, "operation_variables_field_scope", "field/variable scoped to role", ["operationName", "variables", "field_diff", "owner_paths"]))
        if has_semantic:
            steps.append(ChainStep("minimal_impact_readback", role, method, target, "private_marker_scope_mismatch", "no private marker outside current role", ["non_public_marker", "independent_readback", "semantic_oracle_verdict"]))
        return steps

    def _write_reports(self, chains: list[HighOrderChain], semantic: dict[str, list[SemanticFinding]], records: list[dict[str, Any]]) -> None:
        data = {"chains": [asdict(c) for c in chains], "record_count": len(records), "semantic_files": sum(1 for v in semantic.values() if v)}
        (self.reports_dir / "HIGH_ORDER_BUSINESS_CHAINS.json").write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
        lines = [
            "# ALIS X — High-Order Business Logic",
            "",
            "This is the four-part upgrade: semantic understanding, cross-endpoint chaining, state-machine reasoning and business impact synthesis.",
            "It converts weak signals into ordered, proof-oriented chains instead of isolated endpoint checks.",
            "",
            f"- analyzed records: **{len(records)}**",
            f"- chains: **{len(chains)}**",
            "",
        ]
        for c in chains[:60]:
            lines += [
                f"## {c.chain_id} — {c.family}",
                f"- score: **{c.score}/100**",
                f"- status: **{c.status}**",
                f"- story: {c.story}",
                f"- weak signal: {c.weak_signal}",
                f"- impact hypothesis: {c.impact_hypothesis}",
                f"- roles: `{', '.join(c.roles)}`",
                f"- endpoints: `{len(c.endpoints)}`",
                f"- entity refs: `{len(c.entity_refs)}`",
                f"- state markers: `{', '.join(c.state_markers[:8]) or 'none'}`",
            ]
            if c.blockers:
                lines.append("- blockers: " + "; ".join(c.blockers))
            if c.semantic_findings:
                lines.append("- strongest semantic markers:")
                for f in c.semantic_findings[:8]:
                    lines.append(f"  - `{f.path}` kind=`{f.kind}` sensitivity={f.sensitivity} reason=`{f.reason}` sample=`{f.sample[:90]}`")
            lines.append("- ordered proof chain:")
            for s in c.steps:
                lines.append(f"  - `{s.stage}` contract=`{s.contract}` expected=`{s.expected}` evidence=`{', '.join(s.evidence_needed)}`")
            lines.append("")
        (self.reports_dir / "HIGH_ORDER_BUSINESS_CHAINS.md").write_text("\n".join(lines), encoding="utf-8")

        # Split operator reports for the four requested dimensions.
        self._write_dimension_reports(chains)

    def _write_dimension_reports(self, chains: list[HighOrderChain]) -> None:
        dims = {
            "SEMANTIC_UNDERSTANDING": "Semantic Understanding — private/business marker classification",
            "CROSS_ENDPOINT_CHAINING": "Cross-Endpoint Chaining — how endpoints connect into impact paths",
            "STATE_MACHINE_REASONING": "State-Machine Reasoning — state markers and monotonic boundary contracts",
            "BUSINESS_IMPACT_SYNTHESIS": "Business Impact Synthesis — final evidence-first proof stories",
        }
        for filename, title in dims.items():
            lines = [f"# {title}", ""]
            for c in chains[:50]:
                if filename == "SEMANTIC_UNDERSTANDING" and not c.semantic_findings:
                    continue
                if filename == "STATE_MACHINE_REASONING" and not c.state_markers:
                    continue
                lines += [f"## {c.chain_id} — {c.family}", f"- score: **{c.score}**", f"- status: **{c.status}**", f"- story: {c.story}"]
                if filename == "SEMANTIC_UNDERSTANDING":
                    for f in c.semantic_findings[:10]:
                        lines.append(f"- marker `{f.path}` sensitivity={f.sensitivity} kind=`{f.kind}`")
                elif filename == "CROSS_ENDPOINT_CHAINING":
                    lines.append(f"- endpoints: {len(c.endpoints)}")
                    for e in c.endpoints[:8]: lines.append(f"  - `{e}`")
                elif filename == "STATE_MACHINE_REASONING":
                    lines.append("- states: " + (", ".join(c.state_markers[:12]) or "none"))
                    lines.append("- contract: stale/reordered/state-drift checks must remain read-only unless sandbox/no-op is explicit")
                else:
                    lines.append(f"- impact hypothesis: {c.impact_hypothesis}")
                    lines.append("- proof steps: " + " → ".join(s.stage for s in c.steps))
                lines.append("")
            (self.reports_dir / f"{filename}.md").write_text("\n".join(lines), encoding="utf-8")


def run_high_order_business_logic(input_dir: str | Path = "data/input", reports_dir: str | Path = "data/reports", top: int | None = None) -> list[HighOrderChain]:
    return HighOrderBusinessLogic(input_dir, reports_dir).run(top=top)
