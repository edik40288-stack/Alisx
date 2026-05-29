# ALIS X Architecture

ALIS X is a clean rebuild with one purpose: generate high-quality, authorized bug bounty missions and proof conditions quickly.

## Core layers

1. **Loader**: reads captured traffic envelopes.
2. **Extractor**: extracts object IDs and role ownership.
3. **Capability mapper**: classifies endpoints as read/mutation and records accepted/returned objects.
4. **Noise killer**: suppresses public reference endpoints such as countries/currencies/validate.
5. **Planner**: builds missions for BOLA, auth downgrade, workflow/state, idempotency, mass assignment.
6. **Safety policy**: enforces allowlist, authorized testing, active mode, and mutation gates.
7. **Verifier**: only confirms when strict proof conditions pass.
8. **Reporter**: writes human-readable and JSON plans/findings.

## What makes it different from the old project

- No patched-over old reports/evidence.
- No high severity for public reference data.
- No single-request tunnel vision.
- Object/ownership/state/workflow concepts are first-class.
- Findings require proof, not just HTTP 200.
