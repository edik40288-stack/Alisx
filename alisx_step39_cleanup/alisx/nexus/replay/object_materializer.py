from __future__ import annotations

"""Legacy import path for replay object materialization.

Canonical implementation is ``alisx.executor.replay_object_materializer``.
This file intentionally contains no materialization logic so behavior cannot fork
between executor and legacy nexus replay paths.
"""

from alisx.executor.replay_object_materializer import (  # noqa: F401
    materialize_attack_recipes,
    materialize_foreign_object,
    require_materialized_foreign_object,
)

__all__ = [
    "materialize_attack_recipes",
    "materialize_foreign_object",
    "require_materialized_foreign_object",
]
