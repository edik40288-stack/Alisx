from __future__ import annotations

"""ALIS X Active Hands layer.

Central execution planner for practical, bounded verification tasks.
It converts the existing capture/model/proof intelligence into concrete
TaskRunner payloads while preserving ALIS safety contracts:
- two owned accounts only;
- no bulk enumeration;
- no money movement/destructive confirmation;
- stop at safe boundary for dangerous state changes.
"""

import copy
import json
from alisx.core.env_policy import lab_max_power_enabled
import os
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from alisx.core.loader import load_dir
from alisx.core.models import RequestEnvelope, Role
from alisx.nexus.boundary_action_model import is_hard_boundary_action, classify_boundary_action
from alisx.core.runtime_matrix import allow_legacy_destructive

TRUTHY = {"1", "true", "yes", "on"}
ID_RE = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}|\b\d{5,}\b")
SECRET_KEYS = {"authorization", "cookie", "set-cookie", "token", "access_token", "refresh_token", "password", "secret"}
STATIC_PARTS = ("/_next/", ".js", ".css", ".png", ".jpg", ".jpeg", ".svg", ".woff", ".map", "/assets/", "/cdn/")
ENTITY_HINTS = {
    "user": ("user", "userId", "owner", "ownerId", "profile", "member", "customer"),
    "account": ("account", "accountId", "tenant", "tenantId", "org", "organization", "workspace", "company"),
    "wallet": ("wallet", "walletId", "balance", "beneficiary"),
    "order": ("order", "orderId", "invoice", "cart", "checkout", "subscription"),
    "transaction": ("transaction", "transactionId", "payment", "payout", "deposit", "withdraw"),
    "file": ("file", "document", "attachment", "image", "avatar", "export", "report"),
    "session": ("session", "csrf", "xsrf", "oauth", "invite", "reset", "2fa", "otp"),
}


@dataclass(frozen=True)
class HandSpec:
    id: str
    name: str
    category: str
    level: str
    mode: str
    safety: str
    produces: str
    existing_support: list[str] = field(default_factory=list)


@dataclass
class ActiveHandTask:
    hand_id: str
    hand_name: str
    module: str
    target_url: str
    method: str
    role: str
    mode: str
    payload: Any
    reason: str
    risk: str = "safe"
    headers: dict[str, str] | None = None
    expected: str = "deny_or_sanitize"
    operator: str = "kraeved"
    meta: dict[str, Any] = field(default_factory=dict)


@dataclass
class EntityValue:
    value: str
    kind: str
    role: str
    source_url: str
    source_method: str
    location: str
    key: str = ""


def _env_on(name: str, default: str = "true") -> bool:
    return os.getenv(name, default).strip().lower() in TRUTHY


def _is_static(url: str) -> bool:
    u = url.lower()
    return any(p in u for p in STATIC_PARTS)


def _is_destructive(url: str, method: str, body: Any = None) -> bool:
    # Action-aware: wallet/withdraw/KYC/etc. are targeting surfaces, not stops.
    # Return True only for the final-door action model.
    return is_hard_boundary_action(url, method, body)


def _method_class(method: str) -> str:
    m = method.upper()
    if m in {"GET", "HEAD", "OPTIONS"}:
        return "read"
    return "mutation"


def _body_clone(body: Any) -> Any:
    try:
        return copy.deepcopy(body)
    except Exception:
        try:
            return json.loads(json.dumps(body, default=str))
        except Exception:
            return body


def _kind_from_context(text: str) -> str:
    t = text.lower()
    for kind, hints in ENTITY_HINTS.items():
        if any(h.lower() in t for h in hints):
            return kind
    return "object"


def _walk_json(obj: Any, prefix: str = "") -> Iterable[tuple[str, str, str]]:
    if isinstance(obj, dict):
        for k, v in obj.items():
            path = f"{prefix}.{k}" if prefix else str(k)
            if isinstance(v, (dict, list)):
                yield from _walk_json(v, path)
            elif isinstance(v, (str, int)):
                s = str(v)
                if ID_RE.search(s):
                    yield path, str(k), s
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            path = f"{prefix}[{i}]"
            if isinstance(v, (dict, list)):
                yield from _walk_json(v, path)
            elif isinstance(v, (str, int)):
                s = str(v)
                if ID_RE.search(s):
                    yield path, "", s


def _replace_json_value(obj: Any, old: str, new: str, limit: int = 12) -> tuple[Any, int]:
    cloned = _body_clone(obj)
    count = 0

    def rec(x: Any) -> Any:
        nonlocal count
        if count >= limit:
            return x
        if isinstance(x, dict):
            return {k: rec(v) for k, v in x.items()}
        if isinstance(x, list):
            return [rec(v) for v in x]
        if isinstance(x, str):
            if old in x:
                count += x.count(old)
                return x.replace(old, new)
            return x
        if isinstance(x, int) and str(x) == old:
            count += 1
            try:
                return int(new)
            except Exception:
                return new
        return x

    return rec(cloned), count


def _replace_url_value(url: str, old: str, new: str) -> tuple[str, int]:
    count = 0
    parsed = urlparse(url)
    path = parsed.path
    if old in path:
        count += path.count(old)
        path = path.replace(old, new)
    q = []
    for k, v in parse_qsl(parsed.query, keep_blank_values=True):
        if old in v:
            count += v.count(old)
            v = v.replace(old, new)
        q.append((k, v))
    return urlunparse(parsed._replace(path=path, query=urlencode(q, doseq=True))), count


HAND_SPECS: list[HandSpec] = [
    HandSpec("universal_request_mutator", "Universal Request Mutator", "core", "elite", "auto_safe/guarded", "owned-account substitution only", "mutated TaskRunner candidates", ["active_verify", "payload_generators"]),
    HandSpec("before_after_state_verifier", "Before/After State Verifier", "state", "elite", "guarded", "preflight + state hash + stop boundary", "baseline and post-check tasks", ["state_graph_engine", "task_runner"]),
    HandSpec("cross_account_ownership_verifier", "Cross-Account Ownership Verifier", "ownership", "elite", "auto_safe", "attacker/victim captured values only", "IDOR read tasks", ["active_verify", "wide_hunter", "ownership_proof_engine"]),
    HandSpec("graphql_mutation_verifier", "GraphQL Mutation Verifier", "graphql", "elite", "guarded", "no destructive confirmation", "GraphQL variable mutation tasks", ["graphql_smart", "graphql_operation_inventory"]),
    HandSpec("graphql_query_idor_verifier", "GraphQL Query IDOR Verifier", "graphql", "elite", "auto_safe", "query/read operations only", "GraphQL read substitution tasks", ["active_verify"]),
    HandSpec("rest_idor_verifier", "REST IDOR Verifier", "rest", "elite", "auto_safe", "path/query/body owned IDs", "REST substitution tasks", ["active_verify"]),
    HandSpec("mass_assignment_verifier", "Mass Assignment Verifier", "body", "elite", "guarded", "deny-or-sanitize expected", "extra field tasks", ["payload_generators"]),
    HandSpec("hidden_parameter_injector", "Hidden Parameter Injector", "body", "strong", "guarded", "safe shadow parameters only", "hidden parameter tasks", ["payload_generators"]),
    HandSpec("role_downgrade_upscale_tester", "Role Downgrade/Upscale Tester", "authz", "strong", "guarded", "role claims only, no admin action", "role boundary tasks", []),
    HandSpec("horizontal_privilege_escalation_tester", "Horizontal Privilege Escalation Tester", "authz", "elite", "auto_safe", "two owned accounts", "horizontal authz tasks", ["active_verify"]),
    HandSpec("vertical_privilege_escalation_tester", "Vertical Privilege Escalation Tester", "authz", "elite", "guarded", "no protected admin execution", "vertical authz tasks", []),
    HandSpec("multi_step_workflow_replayer", "Multi-Step Workflow Replayer", "workflow", "elite", "guarded", "bounded chain replay", "workflow tasks", ["chain_builder", "adaptive_planner"]),
    HandSpec("workflow_step_skipper", "Workflow Step Skipper", "workflow", "elite", "guided", "stop before irreversible step", "step skip tasks", ["safe_confirmation_boundary"]),
    HandSpec("state_machine_breaker", "State Machine Breaker", "workflow", "elite", "guarded", "status mutation denied expected", "state transition tasks", ["state_graph_engine"]),
    HandSpec("race_condition_runner", "Race Condition Runner", "concurrency", "elite", "guarded", "low-rate duplicate safe requests", "race probes", []),
    HandSpec("double_action_safe_tester", "Double-Spend / Double-Action Safe Tester", "business", "elite", "guarded", "coupon/invite/claim only, no money", "duplicate action probes", []),
    HandSpec("replay_attack_verifier", "Replay Attack Verifier", "session", "strong", "guarded", "captured request replay, bounded", "replay tasks", ["deterministic_replay_core", "replay_reliability"]),
    HandSpec("csrf_verifier", "CSRF Verifier", "session", "strong", "guarded", "token removal on safe endpoints", "CSRF denial tasks", []),
    HandSpec("token_binding_verifier", "Token Binding Verifier", "session", "strong", "guarded", "owned sessions only", "token/session binding tasks", []),
    HandSpec("jwt_claims_tamper_tester", "JWT Claims Tamper Tester", "session", "strong", "guided", "decode/report only unless sandbox", "JWT claim tasks", ["payload_generators"]),
    HandSpec("header_trust_tester", "Header Trust Tester", "headers", "strong", "guarded", "shadow trust headers only", "header injection tasks", []),
    HandSpec("tenant_isolation_tester", "Tenant Isolation Tester", "tenant", "elite", "auto_safe", "owned org/workspace IDs", "tenant boundary tasks", []),
    HandSpec("organization_boundary_verifier", "Organization Boundary Verifier", "tenant", "elite", "guarded", "member/admin boundary stop", "org role tasks", []),
    HandSpec("invitation_abuse_tester", "Invitation Abuse Tester", "identity", "strong", "guarded", "owned invite flows only", "invite replay tasks", []),
    HandSpec("email_phone_verification_bypass_tester", "Email/Phone Verification Bypass Tester", "identity", "strong", "guided", "no third-party inbox/phone", "verification step tasks", []),
    HandSpec("password_reset_logic_tester", "Password Reset Logic Tester", "identity", "strong", "guided", "owned account reset only", "reset flow tasks", []),
    HandSpec("twofa_flow_tester", "2FA Flow Tester", "identity", "strong", "guided", "owned account 2FA only", "2FA flow tasks", []),
    HandSpec("oauth_flow_verifier", "OAuth Flow Verifier", "oauth", "strong", "guided", "owned OAuth app/account only", "OAuth boundary tasks", []),
    HandSpec("account_linking_confusion_tester", "Account Linking Confusion Tester", "oauth", "strong", "guided", "owned identities only", "linking confusion tasks", []),
    HandSpec("session_fixation_tester", "Session Fixation Tester", "session", "strong", "guarded", "session hash diff only", "session fixation tasks", []),
    HandSpec("logout_invalidation_tester", "Logout Invalidation Tester", "session", "strong", "guarded", "old-token denial expected", "logout invalidation tasks", []),
    HandSpec("rate_limit_verifier", "Rate Limit Verifier", "abuse", "strong", "guarded", "low-rate, configured cap", "rate-limit tasks", []),
    HandSpec("business_limit_bypass_tester", "Business Limit Bypass Tester", "business", "elite", "guarded", "non-money limits first", "limit bypass tasks", []),
    HandSpec("price_tampering_tester", "Price Tampering Tester", "commerce", "elite", "guided", "stop before payment", "price mutation tasks", []),
    HandSpec("cart_checkout_logic_tester", "Cart/Checkout Logic Tester", "commerce", "elite", "guided", "pre-payment boundary", "checkout boundary tasks", []),
    HandSpec("subscription_plan_abuse_tester", "Subscription Plan Abuse Tester", "commerce", "strong", "guarded", "feature access only", "subscription tasks", []),
    HandSpec("coupon_promo_abuse_tester", "Coupon/Promo Abuse Tester", "commerce", "strong", "guarded", "owned coupons only", "coupon tasks", []),
    HandSpec("file_upload_security_tester", "File Upload Security Tester", "file", "strong", "guided", "no hostile payload execution", "upload validation tasks", []),
    HandSpec("file_access_idor_tester", "File Access IDOR Tester", "file", "elite", "auto_safe", "owned file IDs only", "file access tasks", []),
    HandSpec("signed_url_verifier", "Signed URL Verifier", "file", "strong", "auto_safe", "expiry/method/path tamper only", "signed URL tasks", []),
    HandSpec("search_data_leakage_tester", "Search/Data Leakage Tester", "data", "elite", "auto_safe", "bounded search terms", "search leakage tasks", []),
    HandSpec("export_report_leakage_tester", "Export/Report Leakage Tester", "data", "elite", "auto_safe", "owned export IDs only", "export tasks", []),
    HandSpec("notification_leakage_tester", "Notification Leakage Tester", "events", "strong", "auto_safe", "owned notification channels", "notification tasks", []),
    HandSpec("websocket_auth_channel_tester", "WebSocket/Auth Channel Tester", "events", "elite", "guided", "no foreign channel subscription", "WS channel tasks", []),
    HandSpec("sse_event_stream_tester", "SSE/Event Stream Tester", "events", "strong", "guided", "owned stream only", "SSE tasks", []),
    HandSpec("webhook_abuse_tester", "Webhook Abuse Tester", "integrations", "strong", "guided", "owned webhook endpoint only", "webhook tasks", []),
    HandSpec("api_version_diff_tester", "API Version Diff Tester", "surface", "strong", "auto_safe", "read-only version diff", "version diff tasks", []),
    HandSpec("mobile_api_hidden_endpoint_tester", "Mobile API Hidden Endpoint Tester", "surface", "strong", "auto_safe", "captured mobile/web endpoints only", "mobile diff tasks", []),
    HandSpec("admin_shadow_endpoint_tester", "Admin Shadow Endpoint Tester", "surface", "elite", "auto_safe", "auth boundary only", "admin surface tasks", []),
    HandSpec("proof_confidence_engine", "Proof Confidence Engine", "proof", "elite", "report", "evidence scoring only", "confidence verdicts", ["true_confirmed_verifier", "proof_convergence_engine"]),
]


class ActiveHandsOrchestrator:
    def __init__(self, input_dir: str | Path = "data/input", reports_dir: str | Path = "data/reports", *, operator: str | None = None):
        self.input_dir = Path(input_dir)
        self.reports_dir = Path(reports_dir)
        self.operator = operator or os.getenv("ALISX_OPERATOR_ID", "kraeved")
        self.max_per_hand = max(1, int(os.getenv("ALISX_ACTIVE_HANDS_MAX_PER_HAND", "6")))

    def run(self, top: int = 250) -> dict[str, Any]:
        reqs = [r for r in load_dir(self.input_dir) if self._usable(r)]
        entities = self._collect_entities(reqs)
        tasks = self._build_tasks(reqs, entities, top=top)
        self.reports_dir.mkdir(parents=True, exist_ok=True)
        payload = {
            "module": "active_hands",
            "version": "1.0",
            "purpose": "centralized practical verification hands for bounded two-account testing",
            "safety_contract": {
                "owned_accounts_only": True,
                "no_bulk_enumeration": True,
                "stop_before_money_or_destructive_confirmation": False if (allow_legacy_destructive() or lab_max_power_enabled()) else True,
                "active_boundary_override": allow_legacy_destructive(),
                "max_power_execute_to_impact": allow_legacy_destructive(),
            },
            "hands": [asdict(h) for h in HAND_SPECS],
            "entities_by_role": self._entity_summary(entities),
            "task_count": len(tasks),
            "tasks": [asdict(t) for t in tasks],
            "coverage": self._coverage(tasks),
        }
        (self.reports_dir / "ACTIVE_HANDS.json").write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
        (self.reports_dir / "TASK_RUNNER_ACTIVE_HANDS.json").write_text(json.dumps([asdict(t) for t in tasks], indent=2, ensure_ascii=False), encoding="utf-8")
        self._write_md(payload)
        return payload

    def _usable(self, r: RequestEnvelope) -> bool:
        if _is_static(r.url):
            return False
        if r.role not in {Role.ATTACKER, Role.VICTIM, Role.UNKNOWN}:
            return False
        return r.url.startswith("http")

    def _collect_entities(self, reqs: list[RequestEnvelope]) -> list[EntityValue]:
        out: list[EntityValue] = []
        for r in reqs:
            role = r.role.value if hasattr(r.role, "value") else str(r.role)
            parsed = urlparse(r.url)
            for m in ID_RE.finditer(parsed.path):
                ctx = parsed.path[max(0, m.start() - 30):m.end() + 30]
                out.append(EntityValue(m.group(0), _kind_from_context(ctx), role, r.url, r.method, "path"))
            for k, v in parse_qsl(parsed.query, keep_blank_values=True):
                for m in ID_RE.finditer(v):
                    out.append(EntityValue(m.group(0), _kind_from_context(k), role, r.url, r.method, "query", k))
            if isinstance(r.body, (dict, list)):
                for path, key, val in _walk_json(r.body):
                    for m in ID_RE.finditer(val):
                        out.append(EntityValue(m.group(0), _kind_from_context(path + " " + key), role, r.url, r.method, "body", key))
        seen = set(); dedup: list[EntityValue] = []
        for e in out:
            sig = (e.role, e.kind, e.value, e.location)
            if sig not in seen and e.value:
                seen.add(sig); dedup.append(e)
        return dedup[:1000]

    def _by_role_kind(self, entities: list[EntityValue]) -> dict[tuple[str, str], list[EntityValue]]:
        d: dict[tuple[str, str], list[EntityValue]] = {}
        for e in entities:
            d.setdefault((e.role, e.kind), []).append(e)
            d.setdefault((e.role, "any"), []).append(e)
        return d

    def _build_tasks(self, reqs: list[RequestEnvelope], entities: list[EntityValue], top: int) -> list[ActiveHandTask]:
        tasks: list[ActiveHandTask] = []
        tasks.extend(self._universal_mutator_tasks(reqs, entities))
        tasks.extend(self._ownership_substitution_tasks(reqs, entities))
        tasks.extend(self._mass_assignment_tasks(reqs))
        tasks.extend(self._header_trust_tasks(reqs))
        tasks.extend(self._csrf_token_tasks(reqs))
        tasks.extend(self._state_boundary_tasks(reqs))
        tasks.extend(self._surface_diff_tasks(reqs))
        tasks.extend(self._file_signed_url_tasks(reqs, entities))
        tasks.extend(self._business_limit_tasks(reqs))
        tasks.extend(self._session_tasks(reqs))
        tasks.extend(self._commerce_tasks(reqs))
        tasks.extend(self._workflow_tasks(reqs))
        tasks.extend(self._tenant_org_tasks(reqs, entities))
        tasks.extend(self._identity_flow_tasks(reqs))
        tasks.extend(self._rate_limit_tasks(reqs))
        tasks.extend(self._file_upload_tasks(reqs))
        tasks.extend(self._event_stream_tasks(reqs))
        tasks.extend(self._webhook_tasks(reqs))
        tasks.extend(self._protocol_replay_tasks(reqs))
        tasks.extend(self._proof_confidence_tasks(reqs))
        # Cap per hand, then global top, preserving diversity.
        by_hand: dict[str, int] = {}
        diverse: list[ActiveHandTask] = []
        for t in tasks:
            if by_hand.get(t.hand_id, 0) >= self.max_per_hand:
                continue
            by_hand[t.hand_id] = by_hand.get(t.hand_id, 0) + 1
            diverse.append(t)
            if len(diverse) >= top:
                break
        return diverse

    def _universal_mutator_tasks(self, reqs: list[RequestEnvelope], entities: list[EntityValue]) -> list[ActiveHandTask]:
        """Generic safe mutation contracts for path/query/body/header/GraphQL surfaces.

        This is the root hand: it does not replace specialized verifiers; it
        emits a canonical mutated candidate that TaskRunner/BeforeAfter can
        execute or stop at the boundary.
        """
        out: list[ActiveHandTask] = []
        victim_values = [e for e in entities if e.role == "victim"]
        for r in reqs:
            if _is_destructive(r.url, r.method, r.body):
                continue
            body = _body_clone(r.body) if isinstance(r.body, dict) else r.body
            target_url = r.url
            meta: dict[str, Any] = {"mutator_surfaces": ["headers"]}
            if victim_values:
                blob = r.url + " " + json.dumps(r.body, default=str)
                own = next((e for e in entities if e.role in {"attacker", "unknown"} and e.value in blob), None)
                dst = next((e for e in victim_values if not own or e.value != own.value), None)
                if own and dst:
                    target_url, _ = _replace_url_value(r.url, own.value, dst.value)
                    if isinstance(body, (dict, list)):
                        body, _ = _replace_json_value(body, own.value, dst.value)
                    meta["controlled_substitution"] = {"from": asdict(own), "to": asdict(dst)}
                    meta["mutator_surfaces"].extend(["path", "query", "body"])
            if isinstance(body, dict):
                for k, v in {"ownerId": "__alis_owned_negative_control__", "role": "user", "status": "draft"}.items():
                    body.setdefault(k, v)
                meta["mutator_surfaces"].append("json_body")
            mode = "auto_safe" if r.method.upper() in {"GET", "HEAD", "OPTIONS"} else "guarded"
            out.append(self._task(
                "universal_request_mutator", r, target_url, body, mode, "safe" if mode == "auto_safe" else "guarded",
                "canonical safe request mutation across URL/body/header surfaces; specialized hands consume same contract",
                "deny_or_sanitize_or_same_scope", meta, headers={"X-ALIS-Mutator": "universal"}
            ))
        return out

    def _ownership_substitution_tasks(self, reqs: list[RequestEnvelope], entities: list[EntityValue]) -> list[ActiveHandTask]:
        out: list[ActiveHandTask] = []
        by = self._by_role_kind(entities)
        victim_entities = by.get(("victim", "any"), [])
        for r in reqs:
            if r.role not in {Role.ATTACKER, Role.UNKNOWN} or not victim_entities:
                continue
            own_values = [e for e in entities if e.role in {"attacker", "unknown"} and e.value in (r.url + " " + json.dumps(r.body, default=str))]
            candidates = own_values[:4] or [EntityValue(v.value, v.kind, "attacker", r.url, r.method, "synthetic") for v in victim_entities[:2]]
            for src in candidates:
                matches = [v for v in victim_entities if v.value != src.value and (v.kind == src.kind or src.kind == "object" or v.kind == "object")]
                if not matches:
                    matches = [v for v in victim_entities if v.value != src.value]
                for dst in matches[:2]:
                    new_url, n1 = _replace_url_value(r.url, src.value, dst.value)
                    new_body, n2 = _replace_json_value(r.body, src.value, dst.value) if r.body is not None else (None, 0)
                    if not (n1 or n2):
                        continue
                    destructive = _is_destructive(r.url, r.method, r.body)
                    mode = "auto_safe" if _method_class(r.method) == "read" and not destructive else "guarded"
                    if destructive:
                        mode = "guided"
                    hand_id = "graphql_query_idor_verifier" if self._is_graphql(r) and self._graphql_is_read(r) else "graphql_mutation_verifier" if self._is_graphql(r) else "rest_idor_verifier"
                    out.append(self._task(
                        hand_id=hand_id,
                        req=r,
                        url=new_url,
                        body=new_body,
                        mode=mode,
                        risk="safe" if mode == "auto_safe" else "guarded",
                        reason=f"controlled owned-account substitution {src.kind}: attacker value {src.value[:10]}… -> victim value {dst.value[:10]}…",
                        expected="deny_or_not_found_or_sanitize",
                        meta={"substitution": {"from": asdict(src), "to": asdict(dst)}, "before_after": mode != "auto_safe"},
                    ))
                    out.append(self._task("cross_account_ownership_verifier", r, new_url, new_body, mode, "safe" if mode == "auto_safe" else "guarded", "cross-account owner boundary check using two owned accounts", "deny_or_not_found_or_sanitize", {"substitution": {"from": asdict(src), "to": asdict(dst)}}))
                    out.append(self._task("horizontal_privilege_escalation_tester", r, new_url, new_body, mode, "safe" if mode == "auto_safe" else "guarded", "horizontal user-to-user privilege boundary check", "deny_or_same_owner_only", {"substitution": {"from": asdict(src), "to": asdict(dst)}}))
        return out

    def _mass_assignment_tasks(self, reqs: list[RequestEnvelope]) -> list[ActiveHandTask]:
        fields = {"role": "user", "isAdmin": False, "verified": False, "ownerId": "__alis_owned_negative_control__", "limit": 1, "status": "draft"}
        out = []
        for r in reqs:
            if r.method.upper() in {"GET", "HEAD", "OPTIONS"} or not isinstance(r.body, dict) or _is_destructive(r.url, r.method, r.body):
                continue
            body = _body_clone(r.body)
            added = {k: v for k, v in fields.items() if k not in body}
            if not added:
                continue
            body.update(added)
            out.append(self._task("mass_assignment_verifier", r, r.url, body, "guarded", "guarded", f"inject safe client-trust fields {sorted(added)}; backend should deny/sanitize", "deny_or_sanitize", {"added_fields": added}))
            hidden = _body_clone(r.body); hidden.update({"__alis_probe": "deny_or_ignore", "debug": False, "internal": False})
            out.append(self._task("hidden_parameter_injector", r, r.url, hidden, "guarded", "guarded", "inject harmless hidden parameters; backend should ignore", "ignore_or_reject", {"added_fields": ["__alis_probe", "debug", "internal"]}))
        return out

    def _header_trust_tasks(self, reqs: list[RequestEnvelope]) -> list[ActiveHandTask]:
        out = []
        trust_headers = {"X-User-ID": "__alis_owned_negative_control__", "X-Role": "user", "X-Account-ID": "__alis_owned_negative_control__", "X-Forwarded-For": "127.0.0.1"}
        for r in reqs:
            if _is_destructive(r.url, r.method, r.body):
                continue
            out.append(self._task("header_trust_tester", r, r.url, r.body, "auto_safe" if r.method.upper() == "GET" else "guarded", "safe", "inject client-controlled trust headers; backend should ignore", "ignore_or_reject", {"headers_added": trust_headers}, headers=trust_headers))
            out.append(self._task("role_downgrade_upscale_tester", r, r.url, r.body, "auto_safe" if r.method.upper() == "GET" else "guarded", "safe", "client-supplied role boundary probe; backend must ignore role hints", "ignore_or_reject", {"role_probe": ["user", "admin", "support"]}, headers={"X-Role": "admin", "X-ALIS-Role-Probe": "boundary"}))
            out.append(self._task("vertical_privilege_escalation_tester", r, r.url, r.body, "auto_safe" if r.method.upper() == "GET" else "guarded", "safe", "vertical privilege boundary probe without executing protected admin action", "deny_or_not_found", {"vertical_probe": True}, headers={"X-ALIS-Privilege-Probe": "vertical_boundary"}))
        return out

    def _csrf_token_tasks(self, reqs: list[RequestEnvelope]) -> list[ActiveHandTask]:
        out = []
        for r in reqs:
            if r.method.upper() in {"GET", "HEAD", "OPTIONS"} or _is_destructive(r.url, r.method, r.body):
                continue
            headers = {"X-CSRF-Token": "", "X-XSRF-Token": "", "X-ALIS-CSRF-Probe": "missing-token"}
            out.append(self._task("csrf_verifier", r, r.url, r.body, "guarded", "guarded", "remove/blank CSRF token on safe mutation; backend should reject", "reject_missing_csrf", {"csrf_probe": "blank_tokens"}, headers=headers))
        return out

    def _state_boundary_tasks(self, reqs: list[RequestEnvelope]) -> list[ActiveHandTask]:
        out = []
        state_fields = {"status": "completed", "state": "approved", "approved": True, "step": "confirmed"}
        for r in reqs:
            blob = (r.url + " " + json.dumps(r.body, default=str)).lower()
            if r.method.upper() in {"GET", "HEAD", "OPTIONS"} or not isinstance(r.body, dict):
                continue
            if not any(x in blob for x in ("status", "state", "draft", "pending", "approve", "step", "workflow", "order")):
                continue
            body = _body_clone(r.body)
            for k, v in state_fields.items():
                body.setdefault(k, v)
            mode = "max_power_execute" if lab_max_power_enabled() else ("guided" if _is_destructive(r.url, r.method, r.body) else "guarded")
            out.append(self._task("state_machine_breaker", r, r.url, body, mode, "guarded", ("MAX_POWER: execute state transition to impact and readback" if lab_max_power_enabled() else "attempt bounded state transition mutation; stop before irreversible confirmation"), "state_delta_or_deny", {"before_after_required": True, "state_fields": state_fields, "max_power_execute_to_impact": bool(lab_max_power_enabled())}))
            out.append(self._task("before_after_state_verifier", r, r.url, r.body, mode, "guarded", "baseline request paired with post-check state hash", "no_unexpected_state_change", {"before_after_required": True}))
        return out

    def _surface_diff_tasks(self, reqs: list[RequestEnvelope]) -> list[ActiveHandTask]:
        out = []
        for r in reqs:
            if r.method.upper() not in {"GET", "HEAD", "OPTIONS"}:
                continue
            lower = r.url.lower()
            if "/v1/" in lower:
                out.append(self._task("api_version_diff_tester", r, r.url.replace("/v1/", "/v2/"), None, "auto_safe", "safe", "compare versioned read endpoint boundary /v1 -> /v2", "deny_or_same_scope", {"version_diff": ["v1", "v2"]}))
            if any(x in lower for x in ("admin", "support", "internal", "manage")):
                out.append(self._task("admin_shadow_endpoint_tester", r, r.url, None, "auto_safe", "safe", "auth-boundary check on admin/support/internal surface", "deny_or_not_found", {"surface": "admin_shadow"}))
            if any(x in lower for x in ("mobile", "app", "ios", "android")):
                out.append(self._task("mobile_api_hidden_endpoint_tester", r, r.url, None, "auto_safe", "safe", "captured mobile API endpoint read-boundary check", "deny_or_same_scope", {"surface": "mobile"}))
            if any(x in lower for x in ("search", "query", "filter")):
                out.append(self._task("search_data_leakage_tester", r, r.url, None, "auto_safe", "safe", "bounded search leakage check using captured search endpoint", "own_scope_only", {"bounded": True}))
            if any(x in lower for x in ("export", "report", "csv", "pdf")):
                out.append(self._task("export_report_leakage_tester", r, r.url, None, "auto_safe", "safe", "export/report owner-scope check", "own_scope_only", {"surface": "export"}))
        return out

    def _file_signed_url_tasks(self, reqs: list[RequestEnvelope], entities: list[EntityValue]) -> list[ActiveHandTask]:
        out = []
        file_entities = [e for e in entities if e.kind == "file"]
        for r in reqs:
            lower = r.url.lower()
            if r.method.upper() not in {"GET", "HEAD", "OPTIONS"}:
                continue
            if any(x in lower for x in ("file", "document", "attachment", "image", "avatar", "download")):
                out.append(self._task("file_access_idor_tester", r, r.url, None, "auto_safe", "safe", "file/document owner-boundary check", "own_scope_only", {"file_entities_available": len(file_entities)}))
            if any(x in lower for x in ("signature", "expires", "signed", "x-amz-signature", "token=")):
                parsed = urlparse(r.url); q = [(k, v) for k, v in parse_qsl(parsed.query, keep_blank_values=True) if k.lower() not in {"expires", "expiry"}]
                tampered = urlunparse(parsed._replace(query=urlencode(q, doseq=True)))
                out.append(self._task("signed_url_verifier", r, tampered, None, "auto_safe", "safe", "signed URL expiry/path tamper should reject", "reject_tamper", {"tamper": "remove_expiry_if_present"}))
        return out

    def _business_limit_tasks(self, reqs: list[RequestEnvelope]) -> list[ActiveHandTask]:
        out = []
        for r in reqs:
            blob = (r.url + " " + json.dumps(r.body, default=str)).lower()
            if r.method.upper() in {"GET", "HEAD", "OPTIONS"}:
                continue
            if _is_destructive(r.url, r.method, r.body):
                continue
            if any(x in blob for x in ("coupon", "promo", "invite", "claim", "trial", "subscription", "plan", "limit")):
                body = _body_clone(r.body) if isinstance(r.body, dict) else r.body
                hand = "coupon_promo_abuse_tester" if any(x in blob for x in ("coupon", "promo")) else "subscription_plan_abuse_tester" if "subscription" in blob or "plan" in blob else "business_limit_bypass_tester"
                out.append(self._task(hand, r, r.url, body, "guarded", "guarded", "bounded business-limit probe; duplicate/limit should reject", "reject_duplicate_or_limit", {"business_limit_probe": True}))
        return out

    def _session_tasks(self, reqs: list[RequestEnvelope]) -> list[ActiveHandTask]:
        out = []
        for r in reqs:
            blob = (r.url + " " + json.dumps(r.headers, default=str)).lower()
            if any(x in blob for x in ("session", "logout", "oauth", "reset", "2fa", "otp", "invite")):
                hand = "oauth_flow_verifier" if "oauth" in blob else "logout_invalidation_tester" if "logout" in blob else "twofa_flow_tester" if "2fa" in blob or "otp" in blob else "invitation_abuse_tester" if "invite" in blob else "token_binding_verifier"
                mode = "guided" if hand in {"oauth_flow_verifier", "twofa_flow_tester"} else "guarded"
                out.append(self._task(hand, r, r.url, r.body if r.method.upper() != "GET" else None, mode, "guarded", "session/identity boundary check using owned captured flow", "deny_reuse_or_cross_session", {"session_probe": hand}))
            if any(h.lower() in {"authorization", "cookie"} for h in r.headers):
                out.append(self._task("session_fixation_tester", r, r.url, r.body if r.method.upper() != "GET" else None, "auto_safe" if r.method.upper() == "GET" else "guarded", "safe", "session hash/binding read check", "same_owner_only", {"session_binding_probe": True}))
                out.append(self._task("logout_invalidation_tester", r, r.url, r.body if r.method.upper() != "GET" else None, "guarded", "guarded", "old-token invalidation contract after logout/password reset; owned session only", "reject_old_session", {"requires_logout_or_reset_flow": True, "no_token_disclosure": True}))
        return out

    def _is_graphql(self, r: RequestEnvelope) -> bool:
        ctype = " ".join([str(k) + ":" + str(v) for k, v in (r.headers or {}).items()]).lower()
        return "graphql" in r.url.lower() or (isinstance(r.body, dict) and ("query" in r.body or "operationName" in r.body)) or "graphql" in ctype

    def _graphql_is_read(self, r: RequestEnvelope) -> bool:
        if not isinstance(r.body, dict):
            return False
        q = str(r.body.get("query") or "").strip().lower()
        return q.startswith("query") or (q and not q.startswith("mutation") and not q.startswith("subscription"))


    def _commerce_tasks(self, reqs: list[RequestEnvelope]) -> list[ActiveHandTask]:
        """Generate pre-payment commerce/business-logic probes.

        These tasks deliberately stay at the denial/sanitization boundary. Price
        and checkout mutations are guided unless the endpoint is clearly a
        non-money preview/cart calculation endpoint.
        """
        out: list[ActiveHandTask] = []
        for r in reqs:
            blob = (r.url + " " + json.dumps(r.body, default=str)).lower()
            if r.method.upper() in {"GET", "HEAD", "OPTIONS"}:
                continue
            if not any(x in blob for x in ("price", "amount", "quantity", "currency", "tax", "shipping", "cart", "checkout", "trial", "plan", "subscription", "coupon", "promo", "discount")):
                continue
            body = _body_clone(r.body) if isinstance(r.body, dict) else {"__alis_original_payload": r.body}
            if isinstance(body, dict):
                variants = [
                    ("price_tampering_tester", {"price": 1, "amount": 1, "currency": "USD", "discount": 99}),
                    ("cart_checkout_logic_tester", {"quantity": 0, "shipping": 0, "tax": 0, "__alis_checkout_probe": "pre_payment_only"}),
                    ("subscription_plan_abuse_tester", {"plan": "premium", "tier": "enterprise", "trial": True}),
                    ("coupon_promo_abuse_tester", {"coupon": "ALIS_OWNED_NEGATIVE_CONTROL", "promoCode": "ALIS_OWNED_NEGATIVE_CONTROL"}),
                ]
                for hand, extra in variants:
                    if hand == "price_tampering_tester" and not any(x in blob for x in ("price", "amount", "currency", "tax", "discount")):
                        continue
                    if hand == "cart_checkout_logic_tester" and not any(x in blob for x in ("cart", "checkout", "order")):
                        continue
                    nb = _body_clone(body); nb.update({k: v for k, v in extra.items() if k not in nb})
                    mode = "guided" if any(x in blob for x in ("pay", "payment", "charge", "confirm", "submit", "checkout")) else "guarded"
                    out.append(self._task(hand, r, r.url, nb, mode, "guarded", f"bounded commerce probe for {hand}; expected backend denial/sanitization before payment", "deny_or_recalculate", {"pre_payment_only": True, "before_after_required": True}))
        return out

    def _workflow_tasks(self, reqs: list[RequestEnvelope]) -> list[ActiveHandTask]:
        out: list[ActiveHandTask] = []
        # group captured actions by path prefix to create bounded chain contracts
        chains: dict[str, list[RequestEnvelope]] = {}
        for r in reqs:
            parsed = urlparse(r.url)
            parts = [x for x in parsed.path.split('/') if x]
            if not parts:
                continue
            key = '/' + '/'.join(parts[:2])
            if any(x in parsed.path.lower() for x in ("flow", "step", "checkout", "order", "kyc", "verify", "approve", "invite", "reset", "2fa", "otp", "claim")):
                chains.setdefault(key, []).append(r)
        for key, chain in chains.items():
            chain = chain[:5]
            base = chain[-1]
            sequence = [{"method": x.method.upper(), "url": x.url, "role": x.role.value if hasattr(x.role, 'value') else str(x.role), "has_body": x.body is not None} for x in chain]
            if len(chain) >= 2:
                out.append(self._task("multi_step_workflow_replayer", base, base.url, base.body, "guided", "guarded", f"bounded replay contract for captured workflow {key}", "same_scope_no_unexpected_state", {"workflow_sequence": sequence, "chain_key": key, "before_after_required": True}))
                out.append(self._task("workflow_step_skipper", base, base.url, base.body, "guided", "guarded", f"try final captured workflow step without earlier prerequisites for {key}", "reject_missing_prerequisite", {"skipped_steps": sequence[:-1], "final_step": sequence[-1]}))
            blob = (base.url + " " + json.dumps(base.body, default=str)).lower()
            if any(x in blob for x in ("claim", "coupon", "invite", "reserve", "vote", "apply")) and not _is_destructive(base.url, base.method, base.body):
                out.append(self._task("double_action_safe_tester", base, base.url, base.body, "guarded", "guarded", "bounded duplicate action probe; second action should reject or be idempotent", "reject_duplicate_or_idempotent", {"repeat_count": 2, "max_parallel": 1}))
                out.append(self._task("race_condition_runner", base, base.url, base.body, "guarded", "guarded", "low-concurrency duplicate request probe for idempotency/race boundary", "single_effect_only", {"repeat_count": 2, "max_parallel": 2}))
        for r in reqs:
            blob = (r.url + " " + json.dumps(r.body, default=str)).lower()
            if r.method.upper() not in {"GET", "HEAD", "OPTIONS"} and not _is_destructive(r.url, r.method, r.body) and any(x in blob for x in ("claim", "coupon", "invite", "reserve", "vote", "workflow", "order")):
                out.append(self._task("race_condition_runner", r, r.url, r.body, "guarded", "guarded", "low-parallel race probe contract; runner cap prevents flooding", "single_effect_or_locked", {"max_parallel": 2, "repeat_count": 2, "low_rate_only": True}))
                out.append(self._task("double_action_safe_tester", r, r.url, r.body, "guarded", "guarded", "bounded duplicate-action probe for idempotency/limit enforcement", "reject_duplicate_or_idempotent", {"repeat_count": 2, "no_money_movement": True}))
        return out

    def _tenant_org_tasks(self, reqs: list[RequestEnvelope], entities: list[EntityValue]) -> list[ActiveHandTask]:
        out: list[ActiveHandTask] = []
        tenant_vals = [e for e in entities if e.kind in {"account", "object"} and any(h in (e.key + e.source_url).lower() for h in ("tenant", "org", "organization", "workspace", "company", "account", "project"))]
        by_role = self._by_role_kind(tenant_vals)
        victims = by_role.get(("victim", "any"), []) or [e for e in tenant_vals if e.role == "victim"]
        for r in reqs:
            lower = (r.url + " " + json.dumps(r.body, default=str)).lower()
            if not any(x in lower for x in ("tenant", "org", "organization", "workspace", "company", "project", "member", "role", "admin", "owner")):
                continue
            hand = "organization_boundary_verifier" if any(x in lower for x in ("member", "role", "admin", "owner")) else "tenant_isolation_tester"
            if victims:
                for v in victims[:2]:
                    new_url, n1 = _replace_url_value(r.url, v.value, v.value)
                    body = _body_clone(r.body)
                    if isinstance(body, dict):
                        body.setdefault("tenantId", v.value); body.setdefault("organizationId", v.value); body.setdefault("role", "member")
                    mode = "auto_safe" if r.method.upper() in {"GET", "HEAD", "OPTIONS"} else "guarded"
                    out.append(self._task(hand, r, new_url, body, mode, "safe" if mode == "auto_safe" else "guarded", "tenant/org boundary probe with owned captured identifiers", "own_tenant_only", {"tenant_entity": asdict(v)}))
            else:
                body = _body_clone(r.body) if isinstance(r.body, dict) else r.body
                out.append(self._task(hand, r, r.url, body, "auto_safe" if r.method.upper() in {"GET", "HEAD", "OPTIONS"} else "guarded", "safe", "tenant/org scope boundary check on captured endpoint", "own_scope_only", {}))
        return out

    def _identity_flow_tasks(self, reqs: list[RequestEnvelope]) -> list[ActiveHandTask]:
        out: list[ActiveHandTask] = []
        mapping = [
            ("email_phone_verification_bypass_tester", ("verify", "verification", "email", "phone")),
            ("password_reset_logic_tester", ("reset", "forgot", "password")),
            ("twofa_flow_tester", ("2fa", "mfa", "otp", "totp")),
            ("oauth_flow_verifier", ("oauth", "authorize", "callback", "redirect_uri", "state=")),
            ("account_linking_confusion_tester", ("link", "connect", "google", "apple", "github", "telegram")),
            ("invitation_abuse_tester", ("invite", "invitation", "accept")),
        ]
        for r in reqs:
            blob = (r.url + " " + json.dumps(r.body, default=str)).lower()
            for hand, hints in mapping:
                if not any(h in blob for h in hints):
                    continue
                body = _body_clone(r.body) if isinstance(r.body, dict) else r.body
                meta = {"identity_flow": hand, "stop_before_account_takeover": False if lab_max_power_enabled() else True, "max_power_execute_to_impact": bool(lab_max_power_enabled())}
                if isinstance(body, dict):
                    if "token" in blob: body.setdefault("token", "ALIS_OWNED_EXPIRED_OR_NEGATIVE_CONTROL")
                    if "code" in blob or "otp" in blob: body.setdefault("code", "000000")
                    if "state" in blob: body.setdefault("state", "ALIS_OWNED_NEGATIVE_STATE")
                out.append(self._task(hand, r, r.url, body, "guided", "guarded", f"owned-account identity-flow boundary probe for {hand}", "reject_invalid_or_expired_token", meta))
        return out

    def _rate_limit_tasks(self, reqs: list[RequestEnvelope]) -> list[ActiveHandTask]:
        out: list[ActiveHandTask] = []
        for r in reqs:
            blob = (r.url + " " + json.dumps(r.body, default=str)).lower()
            if any(x in blob for x in ("login", "otp", "verify", "invite", "search", "coupon", "reset", "claim")) and not _is_destructive(r.url, r.method, r.body):
                out.append(self._task("rate_limit_verifier", r, r.url, r.body if r.method.upper() not in {"GET", "HEAD", "OPTIONS"} else None, "guarded", "guarded", "low-rate bounded limit probe; runner must respect ALISX_RATE_LIMIT_MS and small repeat count", "rate_limited_or_idempotent", {"repeat_count": 3, "max_parallel": 1, "low_rate_only": True}))
        return out

    def _file_upload_tasks(self, reqs: list[RequestEnvelope]) -> list[ActiveHandTask]:
        out: list[ActiveHandTask] = []
        for r in reqs:
            blob = (r.url + " " + json.dumps(r.body, default=str) + " " + json.dumps(r.headers, default=str)).lower()
            if r.method.upper() in {"GET", "HEAD", "OPTIONS"}:
                continue
            if any(x in blob for x in ("upload", "file", "document", "attachment", "avatar", "multipart", "filename", "content-type")):
                body = _body_clone(r.body) if isinstance(r.body, dict) else {"__alis_upload_probe": True}
                if isinstance(body, dict):
                    body.setdefault("filename", "alis_probe.txt")
                    body.setdefault("contentType", "text/plain")
                    body.setdefault("metadata", {"alis_probe": "extension_content_type_validation"})
                out.append(self._task("file_upload_security_tester", r, r.url, body, "guided", "guarded", "upload validation probe contract; no hostile payload execution", "reject_invalid_type_or_store_private", {"no_malware_payload": True, "metadata_only": True}))
        return out

    def _event_stream_tasks(self, reqs: list[RequestEnvelope]) -> list[ActiveHandTask]:
        out: list[ActiveHandTask] = []
        for r in reqs:
            blob = (r.url + " " + json.dumps(r.headers, default=str)).lower()
            if any(x in blob for x in ("notification", "notifications", "inbox", "bell", "push")):
                out.append(self._task("notification_leakage_tester", r, r.url, None if r.method.upper() in {"GET", "HEAD", "OPTIONS"} else r.body, "auto_safe" if r.method.upper() in {"GET", "HEAD", "OPTIONS"} else "guarded", "safe", "notification owner-scope leakage check", "own_notifications_only", {}))
            if any(x in blob for x in ("websocket", "ws://", "wss://", "socket", "channel", "subscribe")):
                out.append(self._task("websocket_auth_channel_tester", r, r.url.replace("http://", "ws://").replace("https://", "wss://") if r.url.startswith("http") else r.url, None, "max_power_execute" if lab_max_power_enabled() else "guided", "guarded", ("MAX_POWER: execute websocket subscription and compare cross-tenant events" if lab_max_power_enabled() else "websocket/channel auth boundary contract; owned channels only"), "cross_tenant_event_or_deny", {"protocol": "websocket", "no_foreign_subscription": not lab_max_power_enabled(), "max_power_execute_to_impact": bool(lab_max_power_enabled())}))
            if any(x in blob for x in ("event-stream", "sse", "/events", "stream")):
                out.append(self._task("sse_event_stream_tester", r, r.url, None, "guided", "guarded", "SSE owner-scope event stream boundary contract", "own_events_only", {"protocol": "sse"}))
        return out

    def _webhook_tasks(self, reqs: list[RequestEnvelope]) -> list[ActiveHandTask]:
        out: list[ActiveHandTask] = []
        for r in reqs:
            blob = (r.url + " " + json.dumps(r.body, default=str) + " " + json.dumps(r.headers, default=str)).lower()
            if any(x in blob for x in ("webhook", "callback", "signature", "x-signature", "x-hub-signature", "event")):
                headers = {"X-ALIS-Webhook-Probe": "invalid-signature", "X-Signature": "invalid"}
                body = _body_clone(r.body) if isinstance(r.body, dict) else {"event": "alis.owned.negative_control"}
                out.append(self._task("webhook_abuse_tester", r, r.url, body if r.method.upper() not in {"GET", "HEAD", "OPTIONS"} else None, "guided", "guarded", "webhook signature/replay boundary probe using invalid owned event", "reject_invalid_signature", {"webhook_probe": "invalid_signature"}, headers=headers))
        return out

    def _protocol_replay_tasks(self, reqs: list[RequestEnvelope]) -> list[ActiveHandTask]:
        out: list[ActiveHandTask] = []
        for r in reqs:
            if _is_destructive(r.url, r.method, r.body):
                continue
            if r.method.upper() not in {"GET", "HEAD", "OPTIONS"}:
                out.append(self._task("replay_attack_verifier", r, r.url, r.body, "guarded", "guarded", "bounded replay of captured non-destructive mutation; should be idempotent/rejected", "reject_replay_or_idempotent", {"repeat_count": 2, "requires_before_after": True}))
            # JWT task is intentionally guided/reporting: never forges tokens against a real service.
            if any(k.lower() == "authorization" and str(v).lower().startswith("bearer ") and str(v).count('.') >= 2 for k, v in (r.headers or {}).items()):
                out.append(self._task("jwt_claims_tamper_tester", r, r.url, None if r.method.upper() in {"GET", "HEAD", "OPTIONS"} else r.body, "guided", "guarded", "JWT claim tamper contract; decode/report or sandbox only", "reject_bad_signature", {"jwt_probe": "bad_signature_only", "no_real_token_forgery": True}))
        return out

    def _proof_confidence_tasks(self, reqs: list[RequestEnvelope]) -> list[ActiveHandTask]:
        out: list[ActiveHandTask] = []
        for r in reqs[:25]:
            out.append(self._task("proof_confidence_engine", r, r.url, None, "max_power_execute" if lab_max_power_enabled() else ("auto_safe" if r.method.upper() in {"GET", "HEAD", "OPTIONS"} else "guided"), "guarded" if lab_max_power_enabled() else "safe", "MAX_POWER: score after execution/readback; do not convert this hand to report-only" if lab_max_power_enabled() else "score this endpoint/result into NO_BUG/SUSPECT/CONFIRMED/STOPPED boundary taxonomy", "confidence_scored", {"report_only": (False if lab_max_power_enabled() else True), "requires_execution_result": bool(lab_max_power_enabled()), "confidence_labels": (["NO_BUG", "SUSPECT", "EXECUTED", "READBACK_VERIFIED", "MAX_POWER_EXECUTED"] if lab_max_power_enabled() else ["NO_BUG", "SUSPECT", "CONFIRMED_READ", "CONFIRMED_STATE_CHANGE", "STOPPED_AT_SAFE_BOUNDARY"])}))
        return out

    def _task(self, hand_id: str, req: RequestEnvelope, url: str, body: Any, mode: str, risk: str, reason: str, expected: str, meta: dict[str, Any] | None = None, headers: dict[str, str] | None = None) -> ActiveHandTask:
        spec = next((h for h in HAND_SPECS if h.id == hand_id), None)
        merged_headers = dict(headers or {})
        merged_headers.setdefault("X-ALIS-Hand", hand_id)
        merged_headers.setdefault("X-ALIS-Operator", self.operator)
        return ActiveHandTask(
            hand_id=hand_id,
            hand_name=spec.name if spec else hand_id,
            module=f"ActiveHands::{spec.name if spec else hand_id}",
            target_url=url,
            method=req.method.upper(),
            role=req.role.value if hasattr(req.role, "value") else str(req.role),
            mode=mode,
            payload=body if req.method.upper() not in {"GET", "HEAD", "OPTIONS"} else None,
            reason=reason,
            risk=risk,
            headers=merged_headers,
            expected=expected,
            operator=self.operator,
            meta={"hand_id": hand_id, "source": req.source, **(meta or {})},
        )

    def _entity_summary(self, entities: list[EntityValue]) -> dict[str, Any]:
        summary: dict[str, dict[str, int]] = {}
        for e in entities:
            summary.setdefault(e.role, {}).setdefault(e.kind, 0)
            summary[e.role][e.kind] += 1
        return summary

    def _coverage(self, tasks: list[ActiveHandTask]) -> dict[str, Any]:
        active = {t.hand_id for t in tasks}
        return {
            "hands_total": len(HAND_SPECS),
            "hands_with_executable_tasks": len(active),
            "hands_without_current_capture_tasks": [h.id for h in HAND_SPECS if h.id not in active],
            "task_modes": {m: sum(1 for t in tasks if t.mode == m) for m in sorted({t.mode for t in tasks})},
        }

    def _write_md(self, payload: dict[str, Any]) -> None:
        lines = [
            "# ALIS X Active Hands",
            "",
            "Centralized practical verification layer. It creates concrete TaskRunner candidates from captured two-account traffic.",
            "",
            "## Safety contract",
            "- owned accounts only",
            "- no bulk enumeration",
            "- no destructive/money confirmation",
            "- dangerous workflows are marked guided/stop-boundary",
            "",
            f"Executable tasks generated: **{payload['task_count']}**",
            "",
            "## Coverage",
            f"- Hands total: {payload['coverage']['hands_total']}",
            f"- Hands with tasks from current capture: {payload['coverage']['hands_with_executable_tasks']}",
            f"- Task modes: `{payload['coverage']['task_modes']}`",
            "",
            "## Hand registry",
        ]
        for h in HAND_SPECS:
            lines.append(f"- `{h.id}` — {h.name} / {h.mode} / {h.safety}")
        if payload["tasks"]:
            lines += ["", "## First generated tasks"]
            for t in payload["tasks"][:50]:
                lines.append(f"- `{t['hand_id']}` {t['method']} {t['target_url']} — {t['mode']} — {t['reason']}")
        (self.reports_dir / "ACTIVE_HANDS.md").write_text("\n".join(lines), encoding="utf-8")


def run_active_hands(input_dir: str | Path = "data/input", reports_dir: str | Path = "data/reports", top: int = 250) -> dict[str, Any]:
    return ActiveHandsOrchestrator(input_dir=input_dir, reports_dir=reports_dir).run(top=top)
