from __future__ import annotations
from dataclasses import asdict
from typing import Dict, List, Tuple
from alisx.core.models import RequestEnvelope, BusinessObject, EndpointCapability, Role

class HunterState:
    def __init__(self):
        self.requests: Dict[str, RequestEnvelope] = {}
        self.objects: Dict[Tuple[str,str], BusinessObject] = {}
        self.endpoints: Dict[Tuple[str,str], EndpointCapability] = {}
        self.links: list[dict] = []

    def add_request(self, env: RequestEnvelope):
        self.requests[env.stable_id] = env

    def add_object(self, obj: BusinessObject):
        key=(obj.kind, obj.value)
        old=self.objects.get(key)
        if not old or obj.confidence > old.confidence:
            self.objects[key]=obj

    def objects_by_kind(self, kind: str) -> list[BusinessObject]:
        return [o for (k,_),o in self.objects.items() if k == kind]

    def objects_by_role(self, role: Role) -> list[BusinessObject]:
        return [o for o in self.objects.values() if o.owner_role == role]

    def add_endpoint(self, cap: EndpointCapability):
        key=(cap.method, cap.endpoint)
        old=self.endpoints.get(key)
        if old:
            old.accepts=sorted(set(old.accepts+cap.accepts))
            old.returns=sorted(set(old.returns+cap.returns))
            old.sensitive_fields=sorted(set(old.sensitive_fields+cap.sensitive_fields))
            old.noise_score=max(old.noise_score,cap.noise_score)
            old.impact_score=max(old.impact_score,cap.impact_score)
            old.seen_roles=sorted(set(old.seen_roles+cap.seen_roles))
        else:
            self.endpoints[key]=cap

    def to_dict(self):
        return {
            "requests": len(self.requests),
            "objects": [asdict(o) for o in self.objects.values()],
            "endpoints": [asdict(e) for e in self.endpoints.values()],
            "links": self.links,
        }
