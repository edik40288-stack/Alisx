# ALIS X step42 — первые 3 исправления

Сделаны только первые 3 шага из утверждённого плана.

## 1. Binding mutation → baseline → actor/session

Изменено в существующем модуле:
- `alisx/nexus/mutation/mutation_plan.py`
- `alisx/nexus/executor/execution_plan.py`

Что сделано:
- mutation получает `auth_binding`;
- binding строится из `source_request_id`, actor/role, tenant/workspace, hash(cookie/auth/csrf);
- убрана ненадёжная проверка `attacker/victim` по тексту cookie как главный критерий;
- auth/baseline metadata передаётся в executor evidence.

## 2. Guarded executor repair-before-block

Изменено в существующем модуле:
- `alisx/nexus/executor/engine.py`

Что сделано:
- перед BLOCKED executor пытается восстановить headers/auth из `baseline_request`;
- если repair успешен — план идёт дальше через обычный scope policy;
- если repair невозможен — BLOCKED остаётся, но теперь пишет `repair_attempts`.

## 3. Replay only after executed

Изменено в существующем модуле:
- `alisx/nexus/replay/engine.py`

Что сделано:
- replay принимает только `EXECUTION_RESULTS.status == EXECUTED`;
- legacy execution rows без status принимаются только если есть execution_id + response;
- если executor дал только BLOCKED/DRY_RUN/ERROR — replay не строит case из mutation candidates;
- отчёт пишет `skipped_no_execution_count`, `skipped_non_executed_results`, `replay_input_contract`.

## Проверки

- `python -m compileall alisx scripts tests` — PASS
- `pytest -q tests/nexus` — 44 passed
- профильные runtime/replay/auth tests — 11 passed
