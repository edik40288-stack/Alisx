# ALIS X — Focused Hunt Mode

Focused Hunt Mode turns the full-auto organism from broad scanning into deep pursuit.

Instead of spreading attention across hundreds of suspects, it selects the top high-value threads and follows them until one of these closure states is reached:

- `IMPACT_CONFIRMED`
- `ACCESS_PROOF_STRONG`
- `DISMISSED`
- `NEEDS_MANUAL_CONTEXT`
- `MAX_DEPTH_REACHED`

## What it does

1. Reads verifier, ownership, auto-attack, task-runner and chain reports.
2. Scores only high-value business threads.
3. Suppresses static/CDN/noise routes.
4. Selects `ALISX_FOCUSED_HUNT_TOP` roots, default 3.
5. Generates a depth-limited task tree:
   - root baseline
   - opposite-role replay/control
   - owner-marker hunt
   - adjacent context expansion
   - deterministic impact closure
6. Pushes those tasks into TaskRunner.
7. Runs true verifier and ownership proof again after the focused pass.

## Why this exists

The project already had many modules. The missing behavior was focus: once a strong signal appeared, the bot moved on too early.

Focused Hunt Mode makes the organism hold a small number of promising threads and pressure them deeper.

## Safety/quality contract

- It does not promote response similarity as a confirmed bug.
- It requires deterministic owner/entity/impact evidence.
- It uses observed target context instead of inventing unbounded paths.
- Non-read actions stay guarded by existing safety gates.
