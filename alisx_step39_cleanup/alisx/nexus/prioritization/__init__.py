from __future__ import annotations

"""Canonical Prioritization Engine layer for ALISX.

This package owns endpoint/surface scoring and budget allocation. It ranks where
mutation, differential and proof budget should go first. It does not execute
requests and does not replace the execute-stage priority planner for already
approved proof tasks.
"""

from .engine import run_prioritization_engine
from .prioritization_schema import PriorityBreakdown, PriorityDecision, PriorityTarget, PrioritizationResult

__all__ = [
    "run_prioritization_engine",
    "PriorityBreakdown",
    "PriorityDecision",
    "PriorityTarget",
    "PrioritizationResult",
]
