# ALISX Deprecated Modules and Legacy Command Redirects

STEP 30 cleanup keeps old files available for compatibility, but removes them
from the canonical run path. The canonical path is now:

```text
alisx unified --profile safe-authenticated
```

or, through the script wrapper:

```text
python scripts/alisx.py unified --profile safe-authenticated
```

## Rules

- Retired modules may generate hypotheses, hints, or compatibility artifacts only.
- Retired modules may not write `confirmed_findings.md` or final report drafts.
- Retired modules may not emit final `CONFIRMED` / `REFUTED` decisions.
- Final status comes only from `alisx.decisions.DecisionEngine` and `FINAL_DECISIONS.json`.
- Canonical public reports are built only by `alisx.reporting.report_builder.ReportBuilder`.

## Deprecated / redirected modules

| Module / command | Old role | Replacement | Notes |
|---|---|---|---|
| `active_verify` / `verify` | standalone verifier | `verification.orchestrator` + `DecisionEngine` | Evidence/hypothesis source only. |
| `wide_hunter` / `wide` | primary hunter/verifier | hypothesis generation inside unified pipeline | Cannot confirm findings. |
| `precision_hunter` / `precision` | primary hunter/verifier | hypothesis generation inside unified pipeline | Cannot confirm findings. |
| `novice_triage` / `novice` | triage report | `operator_summary.md`, `inconclusive_queue.md` | Educational triage only. |
| `logic_fusion` / `logic` | decision synthesis | `state_capability_graph` + orchestrator | Forbidden as decision source. |
| `final_chain_synthesizer` | decision synthesis | orchestrator + `DecisionEngine` | Chain synthesis cannot emit `CONFIRMED`. |
| `true_confirmed_verifier` | external final verifier | `DecisionEngine` | Legacy facts may be evidence hints only. |
| `proof_convergence_engine` | proof-ready promotion | `DecisionContract` + `DecisionEngine` | Cannot mark `CONFIRMED`. |
| `ownership_proof_engine` | ownership proof verdicts | authorization engine + `DecisionEngine` | Ownership signals become evidence only. |
| `full_auto` / `full-auto` | alternate canonical run | `alisx unified --profile ...` | Redirected to unified pipeline. |
| `auto_attack` / `auto-attack` | alternate executor | `UnifiedExecutor` | Direct requests must pass `SafetyGate`. |
| `reporter`, `super_operator`, `production_readiness` | final report writers | `reporting.report_builder` | Reports only from final decisions. |

## Cleanup status

Old modules are not physically deleted yet because they are still useful as
compatibility imports and historical regression sources. They are deprecated in
place, documented here, and legacy commands are redirected to the unified
pipeline so a normal operator run cannot accidentally use duplicate verifier or
confirmed-writer paths.
