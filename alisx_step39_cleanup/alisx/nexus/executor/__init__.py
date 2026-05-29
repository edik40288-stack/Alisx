from __future__ import annotations

# Compatibility exports for the pre-existing legacy executor module. This keeps
# old imports/tests working while making this package the single canonical home
# for the new Guarded Executor layer.
try:  # pragma: no cover - compatibility bridge
    from alisx.nexus.legacy_executor import AutoProof, ProofWriter, run_nexus_executor
except Exception:  # pragma: no cover
    AutoProof = None  # type: ignore
    ProofWriter = None  # type: ignore
    run_nexus_executor = None  # type: ignore

from .engine import run_guarded_executor
from .execution_plan import ExecutionBatchPolicy, ExecutionPlan, GuardDecision
from .execution_result import GuardedExecutionResult, GuardedExecutorReport, ResponseObservation

__all__ = [
    "AutoProof",
    "ProofWriter",
    "run_nexus_executor",
    "run_guarded_executor",
    "ExecutionBatchPolicy",
    "ExecutionPlan",
    "GuardDecision",
    "GuardedExecutionResult",
    "GuardedExecutorReport",
    "ResponseObservation",
]
