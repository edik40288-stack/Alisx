from __future__ import annotations
from typing import Any

IMPACTS = ["public/no impact", "private data", "state change", "capability escalation", "money boundary"]

def classify_impact(payload: dict[str, Any] | str) -> dict[str, Any]:
    text = (payload if isinstance(payload, str) else " ".join(str(v) for v in payload.values())).lower()
    if any(x in text for x in ("withdraw", "balance", "wallet", "payment", "money", "bank")):
        impact, score = "money boundary", 0.95
    elif any(x in text for x in ("role", "admin", "permission", "api_key", "capability")):
        impact, score = "capability escalation", 0.9
    elif any(x in text for x in ("updated", "deleted", "created", "changed", "state", "transfer")):
        impact, score = "state change", 0.88
    elif any(x in text for x in ("email", "phone", "kyc", "ssn", "passport", "private", "victim")):
        impact, score = "private data", 0.9
    else:
        impact, score = "public/no impact", 0.5
    return {"impact": impact, "confidence": score, "impact_marker": impact != "public/no impact", "impact_marker_rate": 1.0 if impact != "public/no impact" else 0.0}

class ImpactClassifier:
    def classify(self, payload: dict[str, Any] | str) -> dict[str, Any]:
        return classify_impact(payload)
