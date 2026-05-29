# GraphQL Engine

Canonical ALISX GraphQL layer. It owns operation → variables → fields → role access → object access analysis.

It reuses legacy `graphql_smart.py` parsing helpers and `GRAPHQL_OPERATION_INVENTORY.json` as input, but it is the single owner of GraphQL-specific mutation candidates, field access matrix and batch-query plans.

This layer does not execute GraphQL traffic. It emits guarded plans for Mutation Engine / Guarded Executor / Replay Harness / ProofV3.
