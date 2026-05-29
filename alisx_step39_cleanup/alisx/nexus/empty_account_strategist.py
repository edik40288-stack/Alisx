from __future__ import annotations

"""Empty-account strategist.

Empty, pre-KYC and newly-created accounts are not low value. They are a
separate security surface: onboarding gates, identity state, wallet previews,
account defaults, referral/affiliate, session/security controls, deposit/withdraw
preconditions and GraphQL ownership boundaries. This module converts a sparse
capture into a bounded multi-step plan instead of letting the organism treat it
as a weak run.

It does not execute destructive actions. It only writes safe objectives and
boundary-aware tasks for the rest of the pipeline.
"""

import json
import re
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from alisx.core.env_policy import lab_max_power_enabled

from alisx.core.loader import load_dir
from alisx.analyzers.capabilities import normalize_endpoint

HIGH_VALUE = (
    "signup", "login", "oauth", "idpresponse", "onboarding", "verify", "kyc", "profile",
    "settings", "security", "session", "2fa", "mfa", "wallet", "balance", "deposit",
    "withdraw", "transaction", "beneficiary", "affiliate", "referral", "graphql",
)
GATE_WORDS = ("verify", "verification", "kyc", "identity", "unverified", "restricted", "disabled", "pending", "limit", "eligible")
GRAPHQL_OP_RE = re.compile(r'"(?:operationName|operation_name)"\s*:\s*"([^"]+)"|\b(query|mutation)\s+([A-Za-z0-9_]+)', re.I)


@dataclass
class EmptyAccountSurface:
    surface_id: str
    family: str
    endpoint: str
    roles: list[str]
    evidence: list[str] = field(default_factory=list)
    priority: int = 0
    state_hypothesis: str = ""


@dataclass
class EmptyAccountTask:
    task_id: str
    family: str
    objective: str
    safe_actions: list[str]
    stop_before: str
    evidence_needed: list[str]
    priority: int
    related_endpoint: str


@dataclass
class EmptyAccountStrategy:
    generated_at: float
    mode: str
    account_state: str
    request_count: int
    paired_surfaces: int
    surfaces: list[EmptyAccountSurface]
    tasks: list[EmptyAccountTask]
    next_best_actions: list[str]


def _body_text(e: Any) -> str:
    return " ".join(str(getattr(e, k, "") or "") for k in ("url", "request_body", "response_body"))[:6000]


def _family(url: str, body: str = "") -> str:
    text = f"{url} {body}".lower()
    if "graphql" in text:
        return "graphql_boundary"
    if any(x in text for x in ("kyc", "verify", "identity", "verification")):
        return "kyc_gate"
    if any(x in text for x in ("wallet", "balance", "deposit", "withdraw", "beneficiary")):
        return "wallet_gate"
    if any(x in text for x in ("session", "security", "2fa", "mfa", "password")):
        return "security_session"
    if any(x in text for x in ("affiliate", "referral", "promo")):
        return "affiliate_referral"
    if any(x in text for x in ("profile", "settings", "account")):
        return "profile_settings"
    if any(x in text for x in ("oauth", "login", "signup", "idpresponse")):
        return "auth_onboarding"
    return "empty_account_general"


def _priority(family: str, evidence: list[str], paired: bool) -> int:
    order = {
        "wallet_gate": 980,
        "kyc_gate": 940,
        "graphql_boundary": 910,
        "security_session": 880,
        "profile_settings": 760,
        "affiliate_referral": 720,
        "auth_onboarding": 700,
        "empty_account_general": 500,
    }
    score = order.get(family, 500)
    if paired:
        score += 90
    if any("gate_marker" in x for x in evidence):
        score += 80
    if any("graphql_operation" in x for x in evidence):
        score += 60
    return score


def _surface_rows(input_dir: Path) -> list[EmptyAccountSurface]:
    envs = load_dir(input_dir) if input_dir.exists() else []
    by_key: dict[str, dict[str, Any]] = {}
    for e in envs:
        url = str(getattr(e, "url", "") or "")
        body = _body_text(e)
        low = body.lower()
        if not any(x in low for x in HIGH_VALUE):
            continue
        key = f"{str(getattr(e, 'method', 'GET')).upper()} {normalize_endpoint(url)}"
        row = by_key.setdefault(key, {"roles": set(), "evidence": set(), "family": _family(url, body), "endpoint": key})
        role = getattr(getattr(e, "role", None), "value", None) or str(getattr(e, "role", "unknown"))
        row["roles"].add(role)
        if any(x in low for x in GATE_WORDS):
            row["evidence"].add("gate_marker:precondition_or_verification_state")
        if "graphql" in low:
            ops = [m.group(1) or m.group(3) for m in GRAPHQL_OP_RE.finditer(body) if (m.group(1) or m.group(3))]
            if ops:
                row["evidence"].add("graphql_operation:" + ",".join(sorted(set(ops))[:4]))
            else:
                row["evidence"].add("graphql_endpoint")
        if str(getattr(e, "status", "")) in {"401", "403"}:
            row["evidence"].add("access_gate_status:" + str(getattr(e, "status")))
        if str(getattr(e, "status", "")) == "200":
            row["evidence"].add("reachable_authenticated_surface")
    out: list[EmptyAccountSurface] = []
    for i, row in enumerate(by_key.values(), 1):
        roles = sorted(x for x in row["roles"] if x and x != "unknown")
        evidence = sorted(row["evidence"])
        fam = row["family"]
        out.append(EmptyAccountSurface(
            surface_id=f"empty_surface_{i:03d}", family=fam, endpoint=row["endpoint"], roles=roles,
            evidence=evidence, priority=_priority(fam, evidence, len(roles) >= 2),
            state_hypothesis=_state_hypothesis(fam),
        ))
    out.sort(key=lambda x: x.priority, reverse=True)
    return out


def _state_hypothesis(family: str) -> str:
    return {
        "wallet_gate": "Pre-KYC wallet/deposit/withdraw boundary may expose state, eligibility, limits, or ownership assumptions.",
        "kyc_gate": "Verification state machine may expose bypass, inconsistent role state, stale eligibility, or unsafe preview logic.",
        "graphql_boundary": "GraphQL operations may reveal hidden onboarding/accounting capabilities even for empty accounts.",
        "security_session": "Fresh accounts still have high-value session/security controls and cross-role ownership boundaries.",
        "profile_settings": "Default profile/settings state may allow mass-assignment, ownership mismatch, or state confusion.",
        "affiliate_referral": "Referral/affiliate defaults may create reward/accounting edges before full verification.",
        "auth_onboarding": "OAuth/signup/onboarding transitions may create identity-linking and state-restoration edges.",
    }.get(family, "Sparse account state still contains boundaries and transitions worth pairing across roles.")


def _task_for(surface: EmptyAccountSurface, i: int) -> EmptyAccountTask:
    return EmptyAccountTask(
        task_id=f"empty_ladder_{i:03d}",
        family=surface.family,
        objective=f"Promote empty-account signal on {surface.family} from observed crumb to highest safe boundary.",
        safe_actions=[
            "compare attacker/victim captured responses for same normalized route",
            "extract account/owner/entity/gate markers from captured bodies",
            "map next UI/API transition without submitting destructive forms",
            "execute through boundary to impact in MAX_POWER; otherwise use read-safe replay",
            "collect before/after readback and DecisionEngine evidence",
        ],
        stop_before=("MAX_POWER: no stop; execute to impact and verify readback" if lab_max_power_enabled() else "foreign/private data exposure, KYC/account mutation, payout/withdrawal/deposit movement, beneficiary change, or irreversible state transition"),
        evidence_needed=["paired route", "state/gate marker", "entity/account marker", "blocked/protected or mismatch signal", "business impact explanation"],
        priority=surface.priority,
        related_endpoint=surface.endpoint,
    )


def run_empty_account_strategist(input_dir: str | Path = "data/input", reports_dir: str | Path = "data/reports", top: int = 40) -> EmptyAccountStrategy:
    input_dir = Path(input_dir); reports_dir = Path(reports_dir)
    reports_dir.mkdir(parents=True, exist_ok=True)
    surfaces = _surface_rows(input_dir)[:top]
    paired = sum(1 for s in surfaces if len(s.roles) >= 2)
    tasks = [_task_for(s, i + 1) for i, s in enumerate(surfaces[:top])]
    request_count = len(load_dir(input_dir)) if input_dir.exists() else 0
    mode = "EMPTY_ACCOUNT_ACTIVE" if request_count and surfaces else "EMPTY_ACCOUNT_NEEDS_CAPTURE"
    result = EmptyAccountStrategy(
        generated_at=time.time(),
        mode=mode,
        account_state="pre_kyc_or_sparse_account",
        request_count=request_count,
        paired_surfaces=paired,
        surfaces=surfaces,
        tasks=tasks,
        next_best_actions=[
            "Treat empty/pre-KYC account as a primary target surface, not a low-signal failure.",
            "Prioritize onboarding, OAuth, KYC gate, wallet preview, profile/settings, sessions, affiliate/referral and GraphQL boundaries.",
            "Escalate small findings through boundary ladders until the highest safe stop point is reached.",
        ],
    )
    _write(result, reports_dir)
    return result


def _write(result: EmptyAccountStrategy, reports_dir: Path) -> None:
    data = asdict(result)
    (reports_dir / "EMPTY_ACCOUNT_STRATEGY.json").write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    lines = [
        "# ALIS X — Empty Account Strategy",
        "",
        "Empty/pre-KYC accounts are treated as a first-class attack surface, not as low signal.",
        "",
        f"- mode: **{result.mode}**",
        f"- account_state: **{result.account_state}**",
        f"- requests: **{result.request_count}**",
        f"- surfaces: **{len(result.surfaces)}**",
        f"- paired_surfaces: **{result.paired_surfaces}**",
        "",
        "## Next best actions",
    ]
    lines += [f"- {x}" for x in result.next_best_actions]
    lines += ["", "## Top surfaces"]
    for s in result.surfaces[:30]:
        lines += [f"- priority={s.priority} family=`{s.family}` roles={','.join(s.roles) or 'unknown'} endpoint=`{s.endpoint}`", f"  - hypothesis: {s.state_hypothesis}"]
        if s.evidence:
            lines.append(f"  - evidence: {', '.join(s.evidence[:5])}")
    lines += ["", "## Bounded tasks"]
    for t in result.tasks[:30]:
        lines += [f"### {t.task_id} — {t.family}", f"- objective: {t.objective}", f"- endpoint: `{t.related_endpoint}`", f"- stop_before: {t.stop_before}", "- safe actions:"]
        lines += [f"  - {x}" for x in t.safe_actions]
    (reports_dir / "EMPTY_ACCOUNT_STRATEGY.md").write_text("\n".join(lines), encoding="utf-8")
