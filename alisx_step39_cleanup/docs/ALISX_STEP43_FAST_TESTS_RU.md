# ALIS X Step43 Fast Runtime Contract Tests

Эти тесты нужны, чтобы не запускать полный `scripts/alisx.py full`, если сломались контракты, которые чинились в step42/step43.

## Быстрый запуск

```powershell
pytest tests\regression\test_step43_fast_runtime_contract_suite.py -q
```

## Что проверяется

1. Mutation не теряет `source_request_id`, cookie/csrf и `auth_binding`; если executable body потерян — mutation блокируется до executor.
2. Guarded executor пытается восстановить auth-envelope из baseline до финального `BLOCKED`.
3. Replay не строит cases из blocked/non-executed mutation candidates.
4. Proof не пишет `confirmed_ready`, если нет execution + stable replay.
5. Hypothesis expansion сохраняется, но execution batch ограничен human-paced режимом.
6. Multipart/form-data с broken boundary блокируется до сети.
7. После `executed=0` и `replay case_count>0 stable=0` action gate переводит execution в controlled human mode, а не в mass shooting.

## Критерий

Все 7 тестов должны пройти. Если падает хотя бы один — полный live-run запускать рано.
