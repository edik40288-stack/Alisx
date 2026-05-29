from __future__ import annotations
import hashlib, json
from alisx.core.models import Mission, Role, MethodClass
from alisx.core.state import HunterState
from alisx.analyzers.noise import is_public_reference_only
from alisx.knowledge.security_knowledge_graph import get_security_knowledge_graph

class MissionPlanner:
    def __init__(self, state: HunterState):
        self.state=state

    def _id(self, data: dict) -> str:
        return hashlib.sha256(json.dumps(data, sort_keys=True, default=str).encode()).hexdigest()[:14]

    def build(self) -> list[Mission]:
        missions=[]
        knowledge_graph = get_security_knowledge_graph()
        for cap in self.state.endpoints.values():
            if cap.noise_score >= 40 and cap.impact_score < 20:
                continue
            if is_public_reference_only(cap.sensitive_fields):
                continue
            base = min(100, cap.impact_score + len(cap.sensitive_fields)*2 + 20)
            if cap.method_class == MethodClass.READ:
                if cap.accepts or cap.returns:
                    data={"c":"bola", "e":cap.endpoint, "m":cap.method}
                    bola_rules = knowledge_graph.get("BOLA").planning_context()
                    missions.append(Mission(
                        id=self._id(data), category="bola_idor", title="Cross-account object authorization check",
                        endpoint=cap.endpoint, method=cap.method, priority=min(100, base+15),
                        role_matrix=["attacker_control","victim_control","attacker_on_victim","victim_on_attacker","anonymous","bad_auth"],
                        object_kinds=sorted(set(cap.accepts+cap.returns)),
                        hypothesis="Objects returned or accepted by this endpoint may be readable across accounts if ownership is not enforced.",
                        safe_to_run=True, mutation=False,
                        steps=[{"source": "SecurityKnowledgeGraph", "verification_strategy": bola_rules["verification_strategy"]}],
                        knowledge=bola_rules,
                    ))
                if "anonymous" not in cap.seen_roles:
                    data={"c":"auth", "e":cap.endpoint, "m":cap.method}
                    bfla_rules = knowledge_graph.get("BFLA").planning_context()
                    missions.append(Mission(
                        id=self._id(data), category="auth_downgrade", title="Anonymous/bad-auth access differential",
                        endpoint=cap.endpoint, method=cap.method, priority=min(100, base+5),
                        role_matrix=["attacker_control","victim_control","anonymous","bad_auth"],
                        object_kinds=cap.returns, hypothesis="Protected read endpoint may expose sensitive fields without valid authorization.",
                        safe_to_run=True, mutation=False,
                        steps=[{"source": "SecurityKnowledgeGraph", "verification_strategy": bfla_rules["verification_strategy"]}],
                        knowledge=bfla_rules,
                    ))
            else:
                cats=[]
                txt=(cap.endpoint+" "+" ".join(cap.accepts+cap.returns+cap.sensitive_fields)).lower()
                if any(x in txt for x in ["status","role","verified","owner","admin"]): cats.append("mass_assignment")
                if any(x in txt for x in ["withdraw","deposit","payment","order","kyc"]): cats.append("state_confusion")
                if any(x in txt for x in ["submit","create","request","payment","withdraw"]): cats.append("idempotency")
                for c in cats or ["mutation_review"]:
                    data={"c":c,"e":cap.endpoint,"m":cap.method}
                    knowledge_key = {"mass_assignment": "MASS_ASSIGNMENT", "state_confusion": "WORKFLOW_STATE_CONFUSION", "idempotency": "IDEMPOTENCY_RACE"}.get(c, "WORKFLOW_STATE_CONFUSION")
                    mutation_rules = knowledge_graph.get(knowledge_key).planning_context()
                    missions.append(Mission(
                        id=self._id(data), category=c, title=f"Business-logic mutation review: {c}",
                        endpoint=cap.endpoint, method=cap.method, priority=min(100, base+25),
                        role_matrix=["attacker_control","before_state","safe_noop_mutation","after_state","replay_duplicate"],
                        object_kinds=sorted(set(cap.accepts+cap.returns)),
                        hypothesis="Mutation endpoint may accept unauthorized fields, reorder workflow state, or duplicate actions.",
                        safe_to_run=False, mutation=True,
                        blockers=["requires explicit mutation authorization and no-op/sandbox controls"],
                        steps=[{"source": "SecurityKnowledgeGraph", "verification_strategy": mutation_rules["verification_strategy"]}],
                        knowledge=mutation_rules,
                    ))
        return sorted(missions, key=lambda m: m.priority, reverse=True)
