from __future__ import annotations
from typing import Any

from .identity_resolver import resolve_relationship

def verify_ownership(*, attacker_identity: str, victim_identity: str, object_owner: str, response: Any = "", object_id: str = "", metadata: dict[str, Any] | None = None) -> dict[str, Any]:
    return resolve_relationship(
        attacker_identity=attacker_identity,
        victim_identity=victim_identity,
        object_owner=object_owner,
        response=response,
        object_id=object_id,
        metadata=metadata or {},
    )

class OwnershipVerifier:
    def verify(self, contract_or_data: Any) -> dict[str, Any]:
        d = contract_or_data if isinstance(contract_or_data, dict) else getattr(contract_or_data, "__dict__", {})
        return verify_ownership(
            attacker_identity=d.get("attacker_identity"),
            victim_identity=d.get("victim_identity"),
            object_owner=d.get("object_owner"),
            response=d.get("response") or d.get("response_marker"),
            object_id=d.get("foreign_object_id"),
            metadata=d.get("metadata") if isinstance(d.get("metadata"), dict) else {},
        )
