# Prioritization Engine

Canonical ALISX v3 layer for target priority and budget allocation.

## Ownership

This package is the single owner of:

- endpoint priority scoring;
- object sensitivity scoring;
- anomaly rarity scoring;
- business impact estimation;
- role/trust-boundary priority scoring;
- mutation/differential/proof budget hints.

Do not duplicate this logic in hunters, proof modules or execution planners.
Those layers should consume `PRIORITIZATION_ENGINE.json`.

## Formula

```text
priority =
  auth_sensitivity
+ object_sensitivity
+ role_boundary_score
+ anomaly_rarity
+ business_impact
+ historical_success
- noise_score
- replay_instability
```

## Reports

- `PRIORITIZATION_ENGINE.json`
- `PRIORITIZATION_ENGINE.md`

## Scope

Planning only. No request execution. Existing guarded runners and Proof Core
remain responsible for replay, verification and final proof contracts.
