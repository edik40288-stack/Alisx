# High-Order Business Logic Upgrade

Adds four proof-oriented reasoning layers:

1. **Semantic Understanding** — classifies private/business markers such as email, KYC, session, wallet, payment, API-key and state fields.
2. **Cross-Endpoint Chaining** — connects related endpoints into one impact path instead of treating every request as an isolated check.
3. **State-Machine Reasoning** — extracts status/state markers and builds safe contracts for stale/reordered/state-drift validation.
4. **Business Impact Synthesis** — turns weak signals into ordered evidence chains: baseline → auth boundary → paired-role control → ownership bridge → state/GraphQL boundary → minimal impact readback.

The module is safe/proof-first. It does not perform destructive actions; it feeds high-value evidence tasks into `EVIDENCE_CHAIN_EXECUTOR` and later validation modules.

Reports:
- `HIGH_ORDER_BUSINESS_CHAINS.md/json`
- `SEMANTIC_UNDERSTANDING.md`
- `CROSS_ENDPOINT_CHAINING.md`
- `STATE_MACHINE_REASONING.md`
- `BUSINESS_IMPACT_SYNTHESIS.md`
