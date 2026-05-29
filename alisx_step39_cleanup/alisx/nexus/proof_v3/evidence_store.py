from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def read_json(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {"items": data}
    except Exception:
        return {}


class EvidenceStore:
    """Read-only evidence adapter for proof_v3.

    It centralizes report loading so proof_v3 does not re-implement any older
    verifier. All prior modules remain evidence producers; this layer is the
    canonical final contract/gate consumer.
    """

    def __init__(self, reports_dir: str | Path = "data/reports", proofs_dir: str | Path = "data/proofs") -> None:
        self.reports_dir = Path(reports_dir)
        self.proofs_dir = Path(proofs_dir)

    def load(self) -> dict[str, Any]:
        names = {
            "differential": "DIFFERENTIAL_ENGINE.json",
            "mutation": "MUTATION_ENGINE.json",
            "workflow": "WORKFLOW_STATE_MACHINE.json",
            "state_violation": "STATE_VIOLATIONS.json",
            "ownership": "OWNERSHIP_PROOF_ENGINE.json",
            "true_confirmed": "TRUE_CONFIRMED_VERIFIER.json",
            "proof_convergence": "PROOF_CONVERGENCE_ENGINE.json",
            "replay": "REPLAY_HARNESS.json",
            "deterministic_replay": "DETERMINISTIC_REPLAY_CORE.json",
            "safe_boundary": "SAFE_CONFIRMATION_BOUNDARY.json",
        }
        return {key: read_json(self.reports_dir / filename) for key, filename in names.items()}

    def write(self, filename: str, data: dict[str, Any]) -> None:
        self.reports_dir.mkdir(parents=True, exist_ok=True)
        (self.reports_dir / filename).write_text(json.dumps(data, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
