# Enterprise Scenario Pack / Rich Platform Mode

This layer raises business-logic coverage for large platforms by adding rich scenario families before normal chain/adaptive execution.

It focuses the bot on high-value product areas:

- identity/security/session/device flows
- account recovery/challenge flows
- org/team role and invite flows
- billing/subscription/paid-feature flows
- developer/API/app/token flows
- ads/business manager/reporting flows
- privacy/profile state flows
- GraphQL operation/field boundaries

## Files

- `alisx/nexus/enterprise_scenario_pack.py`
- `data/reports/ENTERPRISE_SCENARIO_PACK.md/json`
- `data/reports/ROLE_STATE_MATRIX.md/json`

## Env

```env
ALISX_ENTERPRISE_SCENARIO_PACK=true
ALISX_ENTERPRISE_MAX_DOMAINS=6
ALISX_ENTERPRISE_ROUTES_PER_FAMILY=8
ALISX_ENTERPRISE_ROLE_STATE_MATRIX=true
ALISX_RICH_PLATFORM_MODE=true
```

## Safety model

The pack produces proof contracts, role/state matrices and safe browser route targets. It does not perform destructive actions by itself. It gives Scenario Engine, Business Logic Director, Adaptive Planner and TaskRunner better business context.
