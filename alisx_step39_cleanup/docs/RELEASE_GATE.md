# ALIS X — Release Gate

`release_gate.py` is the deterministic final check before using the golden pipeline.
It is not a new brain and it does not run hunters. It only verifies that the
architecture, canonical entrypoints, semantic cortex, registry, syntax and capture
readiness are coherent enough for a test run.

## Verdicts

- `READY_FOR_CAPTURE` — architecture is coherent; no capture is present yet. Start attacker/victim capture.
- `READY_FOR_GOLDEN_RUN` — architecture and dual-role capture are ready for the canonical full-auto run.
- `READY_WITH_WARNINGS` — runnable, but inspect warnings.
- `NOT_READY` — fix blockers first.
- `NEEDS_REPAIR_BEFORE_CAPTURE` — architecture-level blockers exist before any capture.

## Command

```bash
python scripts/alisx.py release-gate --input data/input --reports data/reports --proofs data/proofs
```

Reports:

- `data/reports/RELEASE_GATE.md`
- `data/reports/RELEASE_GATE.json`
