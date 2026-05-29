# Canonical cleanup pass

This pass removes or neutralizes old competing roads to the same responsibility.

## Removed
- `alisx/engines/verifier.py` — orphan legacy verifier, no direct imports/tests.
- `alisx/organism/cohesion.py` — orphan structural audit helper superseded by `alisx.authority`.

## Neutralized to compatibility adapters
- `alisx/nexus/verifier.py` — no independent proof confirmation; returns adapter-only signal.
- `alisx/nexus/final_verifier.py` — no independent final acceptance; DecisionEngine remains final authority.

## Kept as useful compatibility facades
- `alisx/core/safety_gate.py` → canonical `alisx.executor.safety_gate`.
- `alisx/nexus/unified_executor.py` → canonical `alisx.executor.unified_executor`.
- `alisx/nexus/env_policy.py` → canonical `alisx.core.env_policy`.
- `alisx/refutation/refutation_engine.py` → canonical `alisx.decisions.refutation_engine`.

Principle: one implementation road per function; old import paths may remain only as thin facades with no separate decision/execution authority.
