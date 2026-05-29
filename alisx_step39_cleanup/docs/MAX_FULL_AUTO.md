# ALIS X Max Full-Auto

This build is the strongest safe full-auto version of the project:

`attach/capture -> NEXUS -> active verify -> wide hunter -> precision hunter -> guided thinking -> logic fusion -> auto attack executor -> proof files -> final operator summary`

## Main command

```powershell
python scripts/alisx.py attach --attacker-cdp http://127.0.0.1:9222 --victim-cdp http://127.0.0.1:9333 --keep-secrets --analyze-on-exit --full-auto --auto-attack --precision-hunter --guided-thinking --logic-fusion --ui-auto --ui-level 4
```

## Final files

```powershell
notepad .\data\reports\FINAL_OPERATOR_SUMMARY.md
notepad .\data\reports\FULL_AUTO_SUMMARY.md
notepad .\data\proofs\PROOF_INDEX.md
```

## Automatic active checks

- original replay validation through live Chrome/CDP
- auth/no-auth/bad-auth boundary
- attacker/victim same-request replay
- cross-user ID replacement on read/query flows
- GraphQL introspection read check
- safe HPP duplicate parameter check
- safe query drift checks
- safe read race/concurrency stability check
- guarded client-trust/mass-assignment probe when explicitly enabled
- semantic response diff and proof command generation

## Passive/guided checks

High-risk classes are detected and written as guided/passive candidates rather than executed destructively:

- HTTP smuggling
- SSRF/DNS rebinding
- insecure deserialization
- dependency confusion
- cache poisoning
- second-order XSS payload storage
- JWT key confusion forging
- OAuth state tampering

## Safety boundary

The project does not auto-run destructive or exfiltration actions: withdraw/deposit, delete, admin/role takeover, RCE, SSRF callbacks, deserialization payloads, or source-code extraction.
