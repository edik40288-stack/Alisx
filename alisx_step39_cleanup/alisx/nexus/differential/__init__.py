from __future__ import annotations

"""Canonical Differential Engine layer for ALISX.

One official subsystem owns response fingerprinting, micro-diff extraction,
cache/timing/side-effect signals and anomaly ranking. Other modules may consume
its reports, but should not duplicate this logic.
"""

from .engine import DifferentialEngine, run_differential_engine
from .models import DifferentialFinding, ResponseFingerprint, TimingProfile, CacheProfile
from .semantic_delta import semantic_body_delta
from .object_leak_detector import object_leak_delta
from .permission_language_detector import permission_language_delta

__all__ = [
    "DifferentialEngine",
    "run_differential_engine",
    "DifferentialFinding",
    "ResponseFingerprint",
    "TimingProfile",
    "CacheProfile",
    "semantic_body_delta",
    "object_leak_delta",
    "permission_language_delta",
]
