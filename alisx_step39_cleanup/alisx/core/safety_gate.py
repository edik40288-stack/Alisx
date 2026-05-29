from __future__ import annotations

"""Deprecated compatibility facade for the canonical executor SafetyGate.

Canonical import path:
    from alisx.executor.safety_gate import SafetyGate

This module must not grow new behavior. It exists only so old imports keep
working while the authority layer remains under alisx.executor.*.
"""

import warnings

warnings.warn(
    "alisx.core.safety_gate is deprecated; use alisx.executor.safety_gate",
    DeprecationWarning,
    stacklevel=2,
)

from alisx.executor.safety_gate import (
    SafetyDecision,
    SafetyEnv,
    SafetyGate,
    SafetyGateBlocked,
)

__all__ = [
    "SafetyDecision",
    "SafetyEnv",
    "SafetyGate",
    "SafetyGateBlocked",
]
