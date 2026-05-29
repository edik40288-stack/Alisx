# ALIS X — Relentless Investigator

This layer changes behavior from broad scanning to high-pressure thread closure.
It keeps only the strongest top threads alive and repeatedly asks:

- what owner/entity marker is missing?
- what adjacent endpoint can prove it?
- did replay fail because state is stale?
- can this be minimized to a small deterministic proof?

It emits bounded safe/guarded tasks into `RELENTLESS_TASKS.json`, which TaskRunner consumes.
It must end each thread as `CONFIRMED`, `DISMISSED`, or `NEEDS_MANUAL_CONTEXT` through downstream verifiers.
