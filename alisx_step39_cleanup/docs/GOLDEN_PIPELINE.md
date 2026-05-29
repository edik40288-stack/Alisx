# ALIS X Golden Pipeline

This version uses one canonical full-auto spine instead of several competing mini-pipelines.

## Canonical control flow

```text
full_auto.py
  -> golden_pipeline.py
      -> pipeline_audit_pre
      -> module_registry_pre
      -> unified_memory_pre
      -> control_brain_pre
      -> nexus_build
      -> semantic_cortex
      -> planners/hunters
      -> organism_architect
      -> task_runner
      -> safe_confirmation_boundary
      -> proof engines
      -> unified_memory_post
      -> control_brain_post
      -> final summaries
```

## What was cleaned

- Legacy AI planners are no longer part of the canonical full-auto path.
- `semantic_cortex` is the single semantic/reasoning owner.
- `control_brain` is the single decision owner.
- `unified_memory` is the single checked/unchecked/duplicate coverage owner.
- `task_runner` is called once in the golden path.
- `safe_confirmation_boundary` is called once in the golden path.
- Heavy/specialist modules remain available, but they are not allowed to become hidden second brains.

## Compatibility

`run_full_auto()` still exists and old CLI commands still work. By default it delegates into the golden pipeline.
Set `ALISX_GOLDEN_PIPELINE=false` only if you explicitly want the old legacy sequential path.

## Empty capture behavior

With no captured requests, the golden pipeline stops after audit/memory/control reports and returns `NEED_CAPTURE`.
It does not waste cycles creating fake hypotheses or running hunters against empty input.
