# ALISX Step57 — full coverage replay with human-paced active window

## Что исправлено

В step56 replay budget работал как hard cap: если `active_replay_budget=5`, то replay проверял только 5 cases, а остальные фактически откладывались за пределы текущего прогона. Это снижало pressure, но резало coverage и могло пропустить реальные баги.

В step57 исправлено правило:

- полезное coverage не режется;
- `active_replay_budget` теперь означает active window / pacing hint;
- все `EXECUTED` useful rows остаются в replay coverage;
- top-impact rows идут первыми;
- `DEFERRED_BY_REPLAY_BUDGET` больше не используется как потеря coverage.

## Новая модель

```text
EXECUTION_RESULTS: 94 executed
→ prioritize by impact/private marker/readback/bug_class
→ active_replay_budget=5 as pacing/window metadata
→ replay covers all 94 in priority order
→ top impact cases first
```

## Почему так правильно

Никто заранее не знает, где лежит баг. Поэтому нельзя проверять только первые 5 и забывать остальные. Ограничивать нужно скорость и параллельность, а не полезное покрытие.

## Тесты

- `tests/nexus/test_step49_replay_priority_budget.py`
- `tests/nexus/test_step57_full_replay_coverage.py`

Ключевой тест:

```text
94 execution results
active_replay_budget=5
→ case_count=94
→ top-impact первые 5
→ deferred_by_replay_budget_count=0
```
