# Final Chain Synthesis

This final layer converts separate module output into an operator-ready chain story.

It reads:
- `IMPACT_CHAINS.json`
- `HIGH_ORDER_BUSINESS_CHAINS.json`
- `PIPELINE_AUDIT.json`
- `PRECISION_HUNTER.json`
- `GRAPHQL_OPERATION_INVENTORY.json`

It writes:
- `FINAL_CHAIN_SYNTHESIS.md/json`
- `OPERATOR_NEXT_ACTIONS.md`

The goal is to stop the project from ending as isolated checks. A chain is ranked by:
- paired attacker/victim roles;
- high-value endpoints;
- private semantic markers;
- GraphQL boundary surface;
- entity references;
- blockers such as missing paired traffic.

No theoretical issue is marked confirmed. A chain becomes `READY_TO_VALIDATE` only when it has enough evidence to run proof validation.
