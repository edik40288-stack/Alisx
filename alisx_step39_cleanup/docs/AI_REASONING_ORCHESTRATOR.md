# AI Reasoning Orchestrator

This layer turns DeepSeek from an end-of-run summarizer into a stateful reasoning advisor inside the ALISX pipeline.

It adds six safe capabilities:

1. Persistent platform memory from captured requests and reports.
2. Object/role graph over users, wallets, KYC, sessions, GraphQL operations and high-value endpoints.
3. Strategy directives that plan proof chains instead of isolated checks.
4. Semantic/business reasoning over private markers, financial/KYC/session/account surfaces.
5. Multi-step proof-chain reasoning: signal → owner bridge → semantic diff → minimal impact readback.
6. Failure-driven adaptation for replay failures, missing paired traffic and modern SPA/SSO behavior.

Safety boundary: it does not generate destructive exploit steps and does not execute attacks. It creates safe/guided evidence directives consumed by EvidenceChainExecutor and TaskRunner.

Key env flags:

```env
ALISX_AI_REASONING_ORCHESTRATOR=true
ALISX_AI_REASONING_ALLOW_NETWORK=true
ALISX_AI_REASONING_AGGRESSION=2
ALISX_AI_REASONING_TOP=50
```

Reports:

- `AI_REASONING_ORCHESTRATOR.md/json`
- `AI_REASONING_MEMORY.md/json`
- `AI_STRATEGY_DIRECTIVES.md/json`
- `AI_OPERATOR_DIRECTIVES.md`
- `AI_FAILURE_ADAPTATION.md`
