# ALIS X step55 — Readback contract for high-priority mutations

Изменение сделано без нового слоя: усилены существующие `mutation_plan.py` и `executor/execution_plan.py`.

## Что исправлено

P0/P1 mutation теперь не может идти как proof-executable, если у неё нет:

- `readback_request`
- `expected_marker`
- `diff_strategy`
- `impact_type`

Если readback можно безопасно вывести из target endpoint, он добавляется в контракт. Если planner явно указал пустой readback contract, candidate получает:

`NOT_EXECUTABLE_FOR_PROOF`

## Где данные передаются дальше

`MutationCandidate.evidence.readback_contract` → `ExecutionPlan.evidence.readback_contract` → executor/replay/proof.

## Проверки

- `tests/nexus/test_step55_readback_contract.py` — 2 passed
- `tests/nexus` — 60 passed
- `compileall` — PASS
