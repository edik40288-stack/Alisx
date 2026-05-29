from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, asdict, field
from typing import Any, Iterable
from urllib.parse import urlparse

from alisx.core.models import RequestEnvelope, Role, MethodClass, Mission
from alisx.core.state import HunterState
from alisx.analyzers.extractors import flatten
from alisx.analyzers.capabilities import normalize_endpoint, classify_method, sensitive_paths
from alisx.analyzers.noise import NOISE_TERMS, HIGH_VALUE_TERMS, SENSITIVE_FIELDS, is_public_reference_only

STATE_TERMS = {
    "pending", "approved", "rejected", "failed", "cancelled", "canceled", "complete", "completed",
    "verified", "unverified", "submitted", "created", "processing", "expired", "active", "inactive",
}
ACTION_TERMS = {
    "create", "submit", "update", "delete", "cancel", "approve", "reject", "verify", "withdraw",
    "deposit", "transfer", "claim", "redeem", "confirm", "resend", "reset", "change", "bind", "unbind",
}
OBJECT_TERMS = {
    "user", "account", "wallet", "transaction", "kyc", "affiliate", "referral", "order",
    "payment", "withdraw", "deposit", "session", "api_key", "document", "invoice", "card", "bank",
}
PRIVILEGE_FIELDS = {"role", "roles", "is_admin", "isadmin", "admin", "permission", "permissions", "scope", "scopes"}
OWNER_FIELDS = {"owner", "owner_id", "ownerid", "user", "user_id", "userid", "account_id", "wallet_id"}

@dataclass
class NexusObject:
    kind: str
    value: str
    owner_role: str
    first_seen: str
    locations: list[str] = field(default_factory=list)
    evidence: list[str] = field(default_factory=list)
    confidence: float = 0.5

@dataclass
class NexusEndpoint:
    endpoint: str
    method: str
    method_class: str
    roles_seen: list[str] = field(default_factory=list)
    actions: list[str] = field(default_factory=list)
    states: list[str] = field(default_factory=list)
    accepts: list[str] = field(default_factory=list)
    returns: list[str] = field(default_factory=list)
    sensitive_paths: list[str] = field(default_factory=list)
    capability: str = "unknown"
    impact: int = 0
    noise: int = 0
    proof_potential: int = 0
    coverage_notes: list[str] = field(default_factory=list)

@dataclass
class Invariant:
    id: str
    name: str
    category: str
    object_kinds: list[str]
    endpoints: list[str]
    rule: str
    expected_denial: str
    severity_if_broken: str
    confidence: float
    blockers: list[str] = field(default_factory=list)

@dataclass
class Hypothesis:
    id: str
    invariant_id: str
    title: str
    endpoint: str
    method: str
    priority: int
    kind: str
    proof_contract: dict[str, Any]
    steps: list[str]
    safe_mode: str
    blockers: list[str] = field(default_factory=list)

@dataclass
class CoverageDebt:
    flow: str
    reason: str
    missing_objects: list[str]
    next_actions: list[str]
    severity: str = "medium"

class NexusEngine:
    """Application reasoning engine.

    NEXUS does not try to confirm bugs from HTTP status alone. It builds a model of objects,
    owners, actions, state transitions and invariants, then generates proof contracts that a
    replay adapter can execute safely in authorized scope.
    """

    def __init__(self, state: HunterState):
        self.state = state
        self.objects: dict[tuple[str, str], NexusObject] = {}
        self.endpoints: dict[tuple[str, str], NexusEndpoint] = {}
        self.invariants: list[Invariant] = []
        self.hypotheses: list[Hypothesis] = []
        self.coverage_debt: list[CoverageDebt] = []
        self.links: list[dict[str, Any]] = []

    @staticmethod
    def _hash(data: Any, n: int = 14) -> str:
        return hashlib.sha256(json.dumps(data, sort_keys=True, default=str).encode()).hexdigest()[:n]

    @staticmethod
    def _words(text: str) -> set[str]:
        return set(re.findall(r"[a-zA-Z_][a-zA-Z0-9_]{2,}", text.lower()))

    @staticmethod
    def _endpoint_text(env: RequestEnvelope) -> str:
        return " ".join([env.url, env.method, str(env.body)[:3000], str(env.response_body)[:5000]]).lower()

    def build(self) -> "NexusEngine":
        for env in self.state.requests.values():
            self._observe_request(env)
        self._link_objects_to_endpoints()
        self._mine_invariants()
        self._build_hypotheses()
        self._compute_coverage_debt()
        return self

    def _observe_request(self, env: RequestEnvelope) -> None:
        endpoint = normalize_endpoint(env.url)
        text = self._endpoint_text(env)
        words = self._words(text)
        states = sorted(words & STATE_TERMS)
        actions = sorted(words & ACTION_TERMS)
        object_terms = sorted(words & OBJECT_TERMS)
        role = env.role.value

        accepts = self._object_kinds_in_blob(env.body) | self._object_kinds_in_url(env.url)
        returns = self._object_kinds_in_blob(env.response_body)
        sp = sensitive_paths(env.response_body)
        noise = self._noise_score(text, sp)
        impact = self._impact_score(text, sp, states, actions)
        proof = self._proof_potential(env, accepts, returns, sp, states, actions, noise)
        capability = self._capability(env, actions, states, accepts, returns)
        method_class = classify_method(env.method, env.body).value

        key = (env.method, endpoint)
        ep = self.endpoints.get(key) or NexusEndpoint(endpoint=endpoint, method=env.method, method_class=method_class)
        ep.roles_seen = sorted(set(ep.roles_seen + [role]))
        ep.actions = sorted(set(ep.actions + actions))
        ep.states = sorted(set(ep.states + states))
        ep.accepts = sorted(set(ep.accepts + list(accepts)))
        ep.returns = sorted(set(ep.returns + list(returns)))
        ep.sensitive_paths = sorted(set(ep.sensitive_paths + sp))[:120]
        ep.capability = capability if ep.capability == "unknown" else self._merge_capability(ep.capability, capability)
        ep.impact = max(ep.impact, impact)
        ep.noise = max(ep.noise, noise)
        ep.proof_potential = max(ep.proof_potential, proof)
        if not sp and impact >= 60:
            ep.coverage_notes.append("high-value endpoint seen but response has no captured sensitive fields")
        if Role.ATTACKER.value not in ep.roles_seen or Role.VICTIM.value not in ep.roles_seen:
            ep.coverage_notes.append("missing paired attacker/victim coverage")
        self.endpoints[key] = ep

        # Upgrade object inventory from old state objects and raw request/response fields.
        for obj in self.state.objects.values():
            if obj.source == env.source:
                self._add_object(obj.kind, obj.value, obj.owner_role.value, env.source, obj.context.get("path", "unknown"), obj.confidence)
        self._extract_semantic_objects(env)

    def _object_kinds_in_url(self, url: str) -> set[str]:
        path = urlparse(url).path.lower()
        found = {k for k in OBJECT_TERMS if k in path}
        return self._normalize_kinds(found)

    def _object_kinds_in_blob(self, blob: Any) -> set[str]:
        out: set[str] = set()
        if blob is None:
            return out
        for path, val in flatten(blob):
            low = path.lower()
            for k in OBJECT_TERMS:
                if k in low:
                    out.add(k)
            sv = str(val).lower()
            for k in OBJECT_TERMS:
                if k in sv and len(sv) < 500:
                    out.add(k)
        return self._normalize_kinds(out)

    def _normalize_kinds(self, kinds: Iterable[str]) -> set[str]:
        mapping = {"referral": "affiliate", "payment": "order", "withdraw": "transaction", "deposit": "transaction", "document": "kyc", "api_key": "session"}
        return {mapping.get(k, k) for k in kinds if k not in {"user"} or True}

    def _extract_semantic_objects(self, env: RequestEnvelope) -> None:
        for location, blob in [("request", env.body), ("response", env.response_body)]:
            if blob is None:
                continue
            for path, val in flatten(blob):
                low = path.lower().replace("-", "_")
                sv = str(val)
                if len(sv) > 256:
                    continue
                kind = None
                if any(x in low for x in ["wallet"]): kind = "wallet"
                elif any(x in low for x in ["account"]): kind = "account"
                elif any(x in low for x in ["transaction", "tx_"]): kind = "transaction"
                elif any(x in low for x in ["kyc", "document", "verification"]): kind = "kyc"
                elif any(x in low for x in ["affiliate", "referral"]): kind = "affiliate"
                elif any(x in low for x in ["order", "invoice", "payment"]): kind = "order"
                elif any(x in low for x in ["session", "jti", "token"]): kind = "session"
                elif any(x in low for x in ["user", "owner"]): kind = "user"
                if kind and ("id" in low or re.match(r"^[a-zA-Z0-9_\-:.]{6,}$", sv)):
                    self._add_object(kind, sv, env.role.value, env.source, f"{location}.{path}", 0.82)

    def _add_object(self, kind: str, value: str, owner_role: str, source: str, location: str, confidence: float) -> None:
        if kind in {"scalar", "uuid"}:
            kind = "unknown_id"
        key = (kind, value)
        obj = self.objects.get(key)
        if not obj:
            obj = NexusObject(kind=kind, value=value, owner_role=owner_role, first_seen=source, confidence=confidence)
        obj.locations = sorted(set(obj.locations + [location]))[:40]
        obj.evidence = sorted(set(obj.evidence + [source]))[:20]
        obj.confidence = max(obj.confidence, confidence)
        if obj.owner_role == Role.UNKNOWN.value and owner_role != Role.UNKNOWN.value:
            obj.owner_role = owner_role
        self.objects[key] = obj

    def _noise_score(self, text: str, sp: list[str]) -> int:
        score = 0
        if any(x in text for x in NOISE_TERMS):
            score += 50
        if is_public_reference_only(sp):
            score += 60
        if any(x in text for x in HIGH_VALUE_TERMS):
            score -= 25
        return max(0, min(100, score))

    def _impact_score(self, text: str, sp: list[str], states: list[str], actions: list[str]) -> int:
        score = 0
        for t in HIGH_VALUE_TERMS:
            if t in text:
                score += 9
        for s in SENSITIVE_FIELDS:
            if s in text:
                score += 7
        score += min(25, len(sp) * 2)
        score += min(20, len(states) * 4)
        score += min(25, len(actions) * 5)
        if any(x in text for x in ["withdraw", "deposit", "balance", "kyc", "document", "bank", "card"]):
            score += 20
        return min(100, score)

    def _proof_potential(self, env: RequestEnvelope, accepts: set[str], returns: set[str], sp: list[str], states: list[str], actions: list[str], noise: int) -> int:
        score = 0
        if env.role in {Role.ATTACKER, Role.VICTIM}: score += 15
        if accepts and returns: score += 20
        elif accepts or returns: score += 12
        if sp and not is_public_reference_only(sp): score += 25
        if states: score += 12
        if actions: score += 12
        if classify_method(env.method, env.body) == MethodClass.MUTATION: score += 10
        score -= noise // 2
        return max(0, min(100, score))

    def _capability(self, env: RequestEnvelope, actions: list[str], states: list[str], accepts: set[str], returns: set[str]) -> str:
        mc = classify_method(env.method, env.body)
        if mc == MethodClass.READ:
            if returns and accepts:
                return "lookup_by_object"
            if returns:
                return "read_collection_or_me"
            return "read_unknown"
        action_text = " ".join(actions) + " " + env.url.lower() + " " + str(env.body).lower()[:1000]
        for k in ["approve", "reject", "cancel", "withdraw", "deposit", "transfer", "submit", "verify", "update", "delete", "create"]:
            if k in action_text:
                return k
        return "mutation_unknown"

    def _merge_capability(self, old: str, new: str) -> str:
        if old == new: return old
        if old == "unknown": return new
        if new == "unknown": return old
        return old if old != "read_unknown" else new

    def _link_objects_to_endpoints(self) -> None:
        for (method, endpoint), ep in self.endpoints.items():
            ep_text = endpoint.lower() + " " + " ".join(ep.accepts + ep.returns + ep.sensitive_paths).lower()
            for obj in self.objects.values():
                if obj.kind in ep.accepts or obj.kind in ep.returns or obj.value in ep_text:
                    self.links.append({"endpoint": endpoint, "method": method, "object_kind": obj.kind, "object_value": obj.value[:80], "owner_role": obj.owner_role})

    def _mine_invariants(self) -> None:
        for ep in self.endpoints.values():
            if ep.noise >= 70 and ep.impact < 35:
                continue
            kinds = sorted(set(ep.accepts + ep.returns))
            has_paired_roles = Role.ATTACKER.value in ep.roles_seen and Role.VICTIM.value in ep.roles_seen
            if ep.method_class == MethodClass.READ.value and (kinds or ep.sensitive_paths):
                self._add_invariant(
                    name="Object ownership must be enforced on read",
                    category="ownership_read",
                    object_kinds=kinds or ["sensitive_response"],
                    endpoints=[f"{ep.method} {ep.endpoint}"],
                    rule="A user must not read another user's private object or private response fields.",
                    expected_denial="attacker_on_victim must return 401/403/404, empty object, or non-sensitive self-scoped data.",
                    severity_if_broken="high" if ep.impact >= 60 else "medium",
                    confidence=0.72 if has_paired_roles else 0.55,
                    blockers=[] if has_paired_roles else ["missing paired attacker/victim traffic for this endpoint"],
                )
                self._add_invariant(
                    name="Protected data must not be anonymous-readable",
                    category="auth_boundary",
                    object_kinds=kinds or ["sensitive_response"],
                    endpoints=[f"{ep.method} {ep.endpoint}"],
                    rule="Responses with private fields must require valid authorization.",
                    expected_denial="anonymous and bad_auth must not match authenticated sensitive response.",
                    severity_if_broken="high" if ep.impact >= 60 else "medium",
                    confidence=0.68,
                    blockers=[] if ep.sensitive_paths and not is_public_reference_only(ep.sensitive_paths) else ["no non-public sensitive paths captured yet"],
                )
            if ep.method_class == MethodClass.MUTATION.value:
                if any(a in ep.capability for a in ["submit", "withdraw", "deposit", "transfer", "create", "verify"]):
                    self._add_invariant(
                        name="Business action must be idempotent or guarded against duplicate effect",
                        category="idempotency",
                        object_kinds=kinds or ["stateful_action"],
                        endpoints=[f"{ep.method} {ep.endpoint}"],
                        rule="Repeating the same state-changing request must not duplicate money, KYC, reward, or status effects.",
                        expected_denial="duplicate replay must be rejected, no-op, or leave after-state unchanged.",
                        severity_if_broken="critical" if any(x in ep.endpoint.lower() for x in ["withdraw", "deposit", "transfer", "payment"]) else "high",
                        confidence=0.66,
                        blockers=["requires explicit mutation authorization", "requires before/after state capture"],
                    )
                if any(x in " ".join(ep.sensitive_paths + ep.accepts).lower() for x in list(PRIVILEGE_FIELDS | OWNER_FIELDS)):
                    self._add_invariant(
                        name="Client must not control ownership, privilege, or verification state",
                        category="mass_assignment",
                        object_kinds=kinds or ["privileged_field"],
                        endpoints=[f"{ep.method} {ep.endpoint}"],
                        rule="Client-submitted owner/role/status fields must be ignored or rejected unless explicitly intended.",
                        expected_denial="added role/owner/status fields must not change server-side authorization or state.",
                        severity_if_broken="critical" if any(x in ep.endpoint.lower() for x in ["role", "admin", "kyc", "withdraw", "wallet"]) else "high",
                        confidence=0.7,
                        blockers=["requires safe no-op mutation sandbox"],
                    )
                if ep.states or any(x in ep.capability for x in ["approve", "cancel", "reject", "verify"]):
                    self._add_invariant(
                        name="Workflow state transitions must be monotonic and authorized",
                        category="state_confusion",
                        object_kinds=kinds or ["stateful_object"],
                        endpoints=[f"{ep.method} {ep.endpoint}"],
                        rule="Invalid order of states must not unlock protected actions or inconsistent balances/status.",
                        expected_denial="reordered stale-step replay must not create a privileged final state.",
                        severity_if_broken="high",
                        confidence=0.64,
                        blockers=["requires captured lifecycle: created/pending/final states"],
                    )

    def _add_invariant(self, **kwargs: Any) -> None:
        iid = self._hash({k: v for k, v in kwargs.items() if k not in {"confidence"}})
        inv = Invariant(id=iid, **kwargs)
        if not any(x.id == inv.id for x in self.invariants):
            self.invariants.append(inv)

    def _build_hypotheses(self) -> None:
        for inv in self.invariants:
            method, endpoint = inv.endpoints[0].split(" ", 1)
            ep = self.endpoints.get((method, endpoint))
            if not ep:
                continue
            base = ep.impact + ep.proof_potential + int(inv.confidence * 30) - ep.noise
            if inv.blockers:
                base -= 10 * min(3, len(inv.blockers))
            priority = max(0, min(100, base // 2))
            proof_contract = self._proof_contract(inv, ep)
            steps = self._steps_for(inv, ep)
            safe_mode = "passive_plan" if inv.category in {"idempotency", "mass_assignment", "state_confusion"} else "safe_read_replay"
            hyp = Hypothesis(
                id=self._hash({"inv": inv.id, "ep": endpoint, "method": method, "contract": proof_contract}),
                invariant_id=inv.id,
                title=f"Test invariant: {inv.name}",
                endpoint=endpoint,
                method=method,
                priority=priority,
                kind=inv.category,
                proof_contract=proof_contract,
                steps=steps,
                safe_mode=safe_mode,
                blockers=list(inv.blockers),
            )
            self.hypotheses.append(hyp)
        self.hypotheses = sorted(self.hypotheses, key=lambda h: h.priority, reverse=True)

    def _proof_contract(self, inv: Invariant, ep: NexusEndpoint) -> dict[str, Any]:
        common = {
            "invariant": inv.rule,
            "expected_denial": inv.expected_denial,
            "false_positive_rejectors": [
                "public_reference_only_response",
                "status_200_without_sensitive_or_state_diff",
                "same_body_for_all_roles_but_no_private_fields",
                "no_before_after_effect",
            ],
            "required_evidence": [],
        }
        if inv.category == "ownership_read":
            common["required_evidence"] = [
                "attacker_control_response",
                "victim_control_response",
                "attacker_on_victim_response",
                "object_owner_proof",
                "non_public_sensitive_or_victim_unique_marker",
            ]
            common["confirm_when"] = "attacker_on_victim matches victim private data or returns victim-owned object while attacker authenticated"
        elif inv.category == "auth_boundary":
            common["required_evidence"] = ["authenticated_control", "anonymous_response", "bad_auth_response", "non_public_sensitive_paths"]
            common["confirm_when"] = "anonymous or bad_auth response matches authenticated private sensitive response"
        elif inv.category == "idempotency":
            common["required_evidence"] = ["before_state", "first_safe_action", "duplicate_safe_action", "after_state_diff"]
            common["confirm_when"] = "duplicate action causes a second business effect such as balance/status/reward change"
        elif inv.category == "mass_assignment":
            common["required_evidence"] = ["baseline_request", "safe_extra_fields_request", "before_state", "after_state"]
            common["confirm_when"] = "server accepts client-controlled owner/role/status field and changes protected state"
        elif inv.category == "state_confusion":
            common["required_evidence"] = ["state_lifecycle", "stale_or_reordered_step", "final_state_diff"]
            common["confirm_when"] = "invalid transition produces privileged or inconsistent final state"
        return common

    def _steps_for(self, inv: Invariant, ep: NexusEndpoint) -> list[str]:
        if inv.category == "ownership_read":
            return [
                "Replay attacker control request and store private markers.",
                "Replay victim control request and store private markers.",
                "Replace accepted object/user/account/wallet/kyc identifiers with victim-owned values under attacker auth.",
                "Confirm only if attacker receives victim-owned private marker or object, not public reference data.",
            ]
        if inv.category == "auth_boundary":
            return [
                "Replay authenticated control.",
                "Replay same operation with no auth and with invalid auth.",
                "Reject public reference responses; confirm only if private sensitive body matches authenticated control.",
            ]
        if inv.category == "idempotency":
            return [
                "Capture before-state of all related balances/statuses.",
                "Execute or simulate one authorized test-account action.",
                "Replay exact duplicate or idempotency-key variant inside rate limit.",
                "Compare after-state; confirm only on duplicated business effect.",
            ]
        if inv.category == "mass_assignment":
            return [
                "Create baseline no-op/safe mutation on test account.",
                "Add forbidden fields such as owner_id, role, status, verified only in sandbox scope.",
                "Read after-state from independent endpoint.",
                "Confirm only if protected field changed server-side.",
            ]
        if inv.category == "state_confusion":
            return [
                "Capture lifecycle states for the object.",
                "Try stale step, cancelled step, or reordered transition in sandbox.",
                "Read final state through independent endpoint.",
                "Confirm only if invalid order changes protected state or financial/KYC status.",
            ]
        return ["Build controls", "Run safe proof", "Verify diff"]

    def _compute_coverage_debt(self) -> None:
        object_roles: dict[str, set[str]] = {}
        for obj in self.objects.values():
            object_roles.setdefault(obj.kind, set()).add(obj.owner_role)
        critical_flows = {
            "profile": ["user"],
            "wallet/accounts": ["wallet", "account"],
            "transactions": ["transaction", "account"],
            "kyc": ["kyc", "user"],
            "affiliate": ["affiliate", "user"],
            "payments": ["order", "transaction"],
            "session/security": ["session", "user"],
        }
        for flow, kinds in critical_flows.items():
            missing=[]
            for k in kinds:
                roles = object_roles.get(k, set())
                if Role.ATTACKER.value not in roles or Role.VICTIM.value not in roles:
                    missing.append(k)
            if missing:
                self.coverage_debt.append(CoverageDebt(
                    flow=flow,
                    reason="NEXUS cannot prove strong cross-account or state invariants without paired objects for both roles.",
                    missing_objects=missing,
                    next_actions=[f"Visit {flow} flow on attacker account", f"Visit {flow} flow on victim account", "Trigger at least one read endpoint and one lifecycle/status endpoint"],
                    severity="high" if flow in {"wallet/accounts", "transactions", "kyc", "payments"} else "medium",
                ))
        # Endpoint-level debt.
        for ep in self.endpoints.values():
            if ep.impact >= 60 and (Role.ATTACKER.value not in ep.roles_seen or Role.VICTIM.value not in ep.roles_seen):
                self.coverage_debt.append(CoverageDebt(
                    flow=f"paired endpoint coverage: {ep.method} {ep.endpoint}",
                    reason="High-impact endpoint was not observed from both accounts.",
                    missing_objects=[],
                    next_actions=["Open the same UI flow from both authorized accounts", "Regenerate traffic and run nexus plan again"],
                    severity="high",
                ))

    def to_dict(self) -> dict[str, Any]:
        return {
            "summary": {
                "requests": len(self.state.requests),
                "objects": len(self.objects),
                "endpoints": len(self.endpoints),
                "invariants": len(self.invariants),
                "hypotheses": len(self.hypotheses),
                "coverage_debt": len(self.coverage_debt),
            },
            "objects": [asdict(x) for x in self.objects.values()],
            "endpoints": [asdict(x) for x in self.endpoints.values()],
            "links": self.links,
            "invariants": [asdict(x) for x in self.invariants],
            "hypotheses": [asdict(x) for x in self.hypotheses],
            "coverage_debt": [asdict(x) for x in self.coverage_debt],
        }

    def missions(self, min_priority: int = 0) -> list[Mission]:
        out: list[Mission] = []
        for h in self.hypotheses:
            if h.priority < min_priority:
                continue
            out.append(Mission(
                id=h.id,
                category=h.kind,
                title=h.title,
                endpoint=h.endpoint,
                method=h.method,
                priority=h.priority,
                role_matrix=h.proof_contract.get("required_evidence", []),
                object_kinds=[],
                hypothesis=h.proof_contract.get("invariant", ""),
                safe_to_run=h.safe_mode == "safe_read_replay",
                mutation=h.safe_mode != "safe_read_replay",
                steps=[{"step": s} for s in h.steps],
                blockers=h.blockers,
            ))
        return out
