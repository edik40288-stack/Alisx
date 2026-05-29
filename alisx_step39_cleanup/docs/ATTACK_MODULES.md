# Restored Attack Modules

This build restores the module list from `модули.txt` into the auto executor.

Automatically executed in validation-first/safe mode:
- Race Condition (Turbo): concurrent duplicate read/GraphQL-query replay only.
- GraphQL Introspection Burst: standard introspection read check.
- HPP (Param Pollution): duplicate same-value GET parameter drift check.
- Mass Assignment (Hidden): delegated to guarded `client_trust` probe when mutation policy allows it.

Integrated as guided/passive modules, not destructive auto-exploits:
- HTTP Smuggling (CL.TE)
- NoSQL Injection (JSON)
- OAuth State Tampering
- SSRF DNS Rebinding
- JWT Key Confusion
- Type Confusion (JSON)
- Dependency Confusion
- Second-Order XSS
- Cache Poisoning
- Insecure Deserialization

Reports generated:
- `data/reports/ATTACK_MODULES.md`
- `data/reports/ATTACK_MODULES.json`
- `data/reports/NEXUS_AUTO_ATTACK.md`
- `data/proofs/PROOF_INDEX.md`
