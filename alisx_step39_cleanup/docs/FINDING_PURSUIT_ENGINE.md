# Finding Pursuit Engine

This layer closes high-value findings instead of leaving them as manual `SUSPECT` items.

Pipeline role:

```text
TRUE_CONFIRMED_VERIFIER / OWNERSHIP_PROOF_ENGINE / AUTO_ATTACK
→ FINDING_PURSUIT_ENGINE
→ FINDING_PURSUIT_TASKS
→ TaskRunner pursuit pass
→ TRUE_CONFIRMED after pursuit
→ OWNERSHIP after pursuit
```

What it does:

- takes `HIGH_VALUE_SUSPECT`, `SUSPECT`, `NEEDS_IMPACT_REVIEW`, access proofs and ownership review items;
- detects missing evidence: owner marker, entity id, business impact term, fresh replay, GraphQL operation context;
- creates bounded follow-up tasks;
- prioritizes cross-role closure and owner-marker hunting;
- feeds those tasks back into TaskRunner;
- reruns confirmation layers after the pursuit pass.

Default safety bounds:

- read-first;
- non-read work remains guarded;
- destructive actions remain blocked by existing `ALISX_ALLOW_DESTRUCTIVE=false` gate;
- static/CDN/noise routes are suppressed.

Useful env flags:

```env
ALISX_FINDING_PURSUIT_ENGINE=true
ALISX_PURSUIT_TOP=35
ALISX_PURSUIT_MIN_SCORE=55
ALISX_PURSUIT_MAX_TASKS=220
ALISX_PURSUIT_MAX_DEPTH=3
ALISX_PURSUIT_CONTEXT_ENDPOINTS=10
ALISX_PURSUIT_TASKS_PER_FINDING=8
ALISX_TASK_RUNNER_AFTER_PURSUIT=true
ALISX_PURSUIT_TASK_RUNNER_LIMIT=160
```
