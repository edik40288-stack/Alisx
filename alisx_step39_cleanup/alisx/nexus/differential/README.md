# Differential Engine

Canonical response differential layer for ALISX. This package owns response
fingerprinting, micro-diff extraction, weak-signal scoring and anomaly ranking.
Other layers consume `DIFFERENTIAL_ENGINE.json`; they must not reimplement a
parallel differential engine.

## v1 signals

- status transitions
- body object / privilege marker deltas
- header and cookie deltas
- cache profile deltas
- timing drift
- redirect and error signature changes

## v2 signals

- `semantic_body_delta`: JSON/text shape and meaning changes hidden behind same status codes.
- `object_id_leakage_delta`: new object identifiers, especially across roles/accounts.
- `permission_language_shift`: admin/owner/internal/allowed/denied wording changes.
- `cache_anomaly_v2`: cacheability, ETag, TTL and Set-Cookie drift around sensitive responses.
- `latency_percentile_drift`: bucket/percentile latency movement from already observed timings.
- `composite_weak_signal_delta`: combined low-amplitude signals that are stronger together.

## Non-goals

- It does not execute requests.
- It does not replace Guarded Executor or Replay Harness.
- It does not declare proof; Proof v3 remains the final gate.
