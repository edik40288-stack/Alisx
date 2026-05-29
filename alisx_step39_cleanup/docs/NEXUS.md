# ALIS NEXUS — Autonomous Application Reasoning & Proof Engine

This is the architecture I would actually be proud to build on.

NEXUS is not a scanner that fires payloads at endpoints. It is a reasoning engine that builds a model of the application, mines invariants, and generates strict proof contracts.

## Core idea

A serious platform is not broken by random replay. It is broken when an invariant is violated:

- A user must not read another user's private object.
- Anonymous users must not receive private data.
- A cancelled transaction must not create a final balance effect.
- A duplicated withdraw/deposit/reward action must not duplicate its business effect.
- Client-side owner/role/status fields must not control server-side authority.
- Invalid workflow order must not unlock a protected state.

NEXUS tries to infer these rules from captured traffic and then generates the smallest safe proof plan.

## Layers

1. **Observer** — parses captured REST/GraphQL traffic.
2. **Object Graph** — extracts user/account/wallet/transaction/KYC/session/order objects.
3. **Ownership Engine** — maps object ownership by attacker/victim/control roles.
4. **Capability Mapper** — classifies endpoints by read/create/update/submit/cancel/approve/withdraw/deposit behavior.
5. **State Engine** — detects lifecycle terms: pending, approved, cancelled, failed, verified.
6. **Invariant Miner** — generates security rules from object + endpoint + state behavior.
7. **Hypothesis Engine** — turns rules into ranked proof contracts.
8. **Proof Engine** — only confirms with strict required evidence.
9. **Coverage Debt** — tells the operator exactly what flows/objects are missing.
10. **False Positive Killer** — rejects countries/currencies/validate/no-op/status-only findings.

## Commands

```powershell
python scripts/alisx.py doctor
python scripts/alisx.py nexus --input data/input --min-score 60
python scripts/alisx.py run --minutes 120 --min-score 60
```

Reports:

```powershell
notepad .\data\reports\NEXUS_EXHIBIT.md
notepad .\data\reports\NEXUS_PLAN.md
notepad .\data\reports\NEXUS_COVERAGE_DEBT.md
notepad .\data\reports\NEXUS_INVARIANTS.md
```

## What NEXUS refuses to call a bug

- Public reference data such as countries, currencies, languages, phone codes.
- HTTP 200 without private data or state effect.
- Same response for all roles when the response is public.
- A mutation that returns OK but changes no independent after-state.
- A hypothesis missing attacker/victim controls.

## What NEXUS considers proof

Every confirmed issue must have:

1. control request,
2. attack request,
3. expected denial,
4. actual violation,
5. business impact.

Without all five, the result stays a hypothesis.
