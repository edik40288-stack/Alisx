from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from alisx.core.loader import load_dir
from alisx.core.models import Role
from alisx.nexus.graphql_smart import is_graphql_body, operation_summary, graphql_fingerprint, collect_entity_values, describe_graphql


@dataclass
class GraphQLOpRecord:
    fingerprint: str
    endpoint: str
    role: str
    source: str
    status: int | None
    operation_count: int
    operation_names: list[str] = field(default_factory=list)
    risks: list[str] = field(default_factory=list)
    entity_values: list[str] = field(default_factory=list)
    operation_kinds: list[str] = field(default_factory=list)
    risk_buckets: list[str] = field(default_factory=list)
    domain: str = "general"
    sensitivity: str = "low"
    operation_class: str = "query"
    verdict: str = "GRAPHQL_CLASSIFIED"
    executable_request_envelope: dict[str, Any] = field(default_factory=dict)



def reconstruct_executable_request_envelope(e: Any) -> dict[str, Any]:
    """Build a replay-ready GraphQL HTTP envelope from captured traffic.

    Inventory/report layers must not execute it, but downstream replay and
    verifier engines need the exact method/url/headers/body shape so GraphQL is
    not reduced to an endpoint-only hint.
    """
    headers = dict(getattr(e, "headers", {}) or {})
    body = getattr(e, "body", None)
    return {
        "method": getattr(e, "method", "POST") or "POST",
        "url": getattr(e, "url", ""),
        "headers": headers,
        "body": body,
        "role": getattr(getattr(e, "role", None), "value", str(getattr(e, "role", "unknown"))),
        "source": getattr(e, "source", ""),
        "operation_summary": operation_summary(body),
        "replay_ready": bool(getattr(e, "url", None) and body is not None),
    }

def classify_graphql_domain(names: list[str], risks: list[str], body: Any, response: Any) -> tuple[str, str]:
    text = " ".join(names + risks) + " " + json.dumps({"body": body, "response": response}, default=str, ensure_ascii=False)[:20000]
    low = text.lower()
    domains = [
        ("wallet_accounting", ["wallet", "balance", "ledger", "asset", "accounting"]),
        ("money_movement", ["withdraw", "deposit", "transfer", "payout", "beneficiar", "iban", "card"]),
        ("kyc_identity", ["kyc", "identity", "document", "verification", "personal", "address"]),
        ("session_security", ["session", "oauth", "mfa", "2fa", "token", "device", "login", "password"]),
        ("account_profile", ["account", "profile", "user", "customer", "email", "phone"]),
        ("affiliate_referral", ["affiliate", "referral", "commission", "partner"]),
        ("trading_orders", ["order", "trade", "quote", "market", "exchange"]),
    ]
    domain = "general"
    for name, needles in domains:
        if any(n in low for n in needles):
            domain = name
            break
    writeish = any(x in low for x in ["mutation", "create", "update", "delete", "remove", "withdraw", "transfer", "submit", "verify", "disable", "enable", "revoke", "change", "set", "add", "cancel", "order", "trade", "buy", "sell"])
    high = domain in {"wallet_accounting", "money_movement", "kyc_identity", "session_security"}
    if writeish and high:
        sensitivity = "critical_guarded"
    elif writeish:
        sensitivity = "write_guarded"
    elif high:
        sensitivity = "sensitive_read"
    else:
        sensitivity = "low"
    return domain, sensitivity


def semantic_graphql_buckets(names: list[str], risks: list[str], kinds: list[str], domain: str, sensitivity: str, body: Any, response: Any) -> tuple[list[str], list[str], str]:
    """Classify GraphQL operations even when the client hides names behind persisted queries.

    Returns (risk_buckets, operation_kinds, operation_class). It deliberately
    avoids leaving meaningful wallet/KYC/session/accounting traffic as UNKNOWN.
    """
    text = " ".join(names + risks + kinds + [domain, sensitivity]) + " " + json.dumps({"body": body, "response": response}, default=str, ensure_ascii=False)[:30000]
    low = text.lower()
    out: set[str] = set()
    op_kinds = {k for k in kinds if k and k != "unknown"}
    if "mutation" in low or any(x in low for x in ["create", "update", "delete", "remove", "submit", "verify", "enable", "disable", "revoke", "withdraw", "transfer", "add", "change", "cancel"]):
        op_kinds.add("mutation")
    elif "query" in low or names or body:
        op_kinds.add("query")
    if domain == "wallet_accounting":
        out.update({"wallet", "accounting", "ownership_candidate"})
    elif domain == "money_movement":
        out.update({"money_movement", "wallet", "sensitive_mutation" if "mutation" in op_kinds else "sensitive_read"})
    elif domain == "kyc_identity":
        out.update({"kyc", "identity", "privacy_boundary"})
    elif domain == "session_security":
        out.update({"session", "auth", "token_boundary"})
    elif domain == "account_profile":
        out.update({"account", "profile", "ownership_candidate"})
    elif domain == "affiliate_referral":
        out.update({"affiliate", "business_logic"})
    elif domain == "trading_orders":
        out.update({"trading", "order_state", "business_logic"})
    if sensitivity in {"critical_guarded", "write_guarded"}:
        out.add("sensitive_mutation")
    elif sensitivity == "sensitive_read":
        out.add("sensitive_read")
    if any(x in low for x in ["id", "user", "account", "customer", "owner", "profile"]):
        out.add("ownership_candidate")
    if not out:
        out.add("general_query")
    operation_class = "mutation" if "mutation" in op_kinds else "query"
    return sorted(out), sorted(op_kinds or {operation_class}), operation_class


def build_graphql_inventory(input_dir: str | Path = "data/input", reports_dir: str | Path = "data/reports", top: int = 250) -> list[GraphQLOpRecord]:
    input_dir = Path(input_dir)
    reports_dir = Path(reports_dir)
    reports_dir.mkdir(parents=True, exist_ok=True)
    records: list[GraphQLOpRecord] = []
    seen: set[str] = set()
    for e in load_dir(input_dir):
        if e.role not in {Role.ATTACKER, Role.VICTIM}:
            continue
        if not ("graphql" in e.url.lower() or is_graphql_body(e.body)):
            continue
        summ = operation_summary(e.body)
        ops = summ.get("operations", [])
        # Persisted-query clients often provide only operationName/variables.
        # Keep operationName, kind, domain and sensitivity explicit so `/graphql`
        # is no longer a black-box UNKNOWN bucket.
        names = [str(op.get("name") or op.get("kind") or "anonymous") for op in ops]
        risks = [str(op.get("risk") or "unknown") for op in ops]
        kinds = [str(op.get("kind") or "unknown") for op in ops]
        domain, sensitivity = classify_graphql_domain(names, risks, e.body, e.response_body)
        risk_buckets, kinds, operation_class = semantic_graphql_buckets(names, risks, kinds, domain, sensitivity, e.body, e.response_body)
        values = sorted(set(summ.get("entity_values") or []) | collect_entity_values(e.response_body))[:120]
        fp = graphql_fingerprint(e.body)
        key = f"{e.role.value}:{e.url}:{fp}:{e.status}:{','.join(names[:5])}"
        if key in seen:
            continue
        seen.add(key)
        records.append(GraphQLOpRecord(
            fingerprint=fp,
            endpoint=e.url,
            role=e.role.value,
            source=e.source,
            status=e.status,
            operation_count=int(summ.get("count") or 0),
            operation_names=names[:20],
            risks=risks[:20],
            entity_values=values,
            operation_kinds=kinds[:20],
            risk_buckets=risk_buckets[:20],
            domain=domain,
            sensitivity=sensitivity,
            operation_class=operation_class,
        ))
        if len(records) >= top:
            break
    _write(records, reports_dir)
    return records


def _write(records: list[GraphQLOpRecord], reports_dir: Path) -> None:
    data = [asdict(r) for r in records]
    (reports_dir / "GRAPHQL_OPERATION_INVENTORY.json").write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    lines = ["# ALIS X — GraphQL Operation Inventory", "", "Operation-aware inventory used before active verification/executor so `/graphql` is not treated as one black-box endpoint.", "", f"Total records: **{len(records)}**", ""]
    by_risk: dict[str, int] = {}
    by_domain: dict[str, int] = {}
    by_sensitivity: dict[str, int] = {}
    for r in records:
        for risk in r.risk_buckets or r.risks or ["unknown"]:
            by_risk[risk] = by_risk.get(risk, 0) + 1
        by_domain[r.domain] = by_domain.get(r.domain, 0) + 1
        by_sensitivity[r.sensitivity] = by_sensitivity.get(r.sensitivity, 0) + 1
    lines += ["## Risk buckets", ""]
    for k, v in sorted(by_risk.items()):
        lines.append(f"- {k}: {v}")
    lines += ["", "## Domains", ""]
    for k, v in sorted(by_domain.items()):
        lines.append(f"- {k}: {v}")
    lines += ["", "## Sensitivity", ""]
    for k, v in sorted(by_sensitivity.items()):
        lines.append(f"- {k}: {v}")
    lines += ["", "## Operations", ""]
    for i, r in enumerate(records[:120], 1):
        lines += [
            f"### {i}. `{r.fingerprint}`",
            f"- role: `{r.role}`",
            f"- status: `{r.status}`",
            f"- endpoint: `{r.endpoint}`",
            f"- operations: `{', '.join(r.operation_names[:8]) or 'unknown'}`",
            f"- risks: `{', '.join((r.risk_buckets or r.risks)[:8]) or 'unknown'}`",
            f"- domain: `{r.domain}` sensitivity: `{r.sensitivity}` class: `{r.operation_class}`",
            f"- captured entity values: `{len(r.entity_values)}`",
            f"- executable envelope: `{'yes' if r.executable_request_envelope.get('replay_ready') else 'no'}`",
            "",
        ]
    (reports_dir / "GRAPHQL_OPERATION_INVENTORY.md").write_text("\n".join(lines), encoding="utf-8")


def run_graphql_inventory(input_dir: str | Path = "data/input", reports_dir: str | Path = "data/reports", top: int = 250) -> list[GraphQLOpRecord]:
    return build_graphql_inventory(input_dir=input_dir, reports_dir=reports_dir, top=top)
