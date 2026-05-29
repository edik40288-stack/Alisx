from __future__ import annotations

"""Compatibility facade for runtime classification data.

Boundary terms and classification logic live in alisx.core.runtime_matrix.
"""

from alisx.core.runtime_matrix import (
    ACTIVE_METHODS,
    SAFE_METHODS,
    SafetyClassification,
    classify_request,
    is_blocked_classification,
)

__all__ = [
    "ACTIVE_METHODS",
    "SAFE_METHODS",
    "SafetyClassification",
    "classify_request",
    "is_blocked_classification",
]
