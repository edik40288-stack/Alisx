# ALIS X Step49 — Replay Priority Budget

## Что исправлено
Replay больше не гоняет все executed cases сразу. Он сначала берёт top-impact кандидатов, а остальные оставляет в очереди.

## Правило
- `EXECUTION_RESULTS` может содержать много выполненных проверок.
- `REPLAY_HARNESS` берёт только top N по impact-priority.
- По умолчанию N = 5.
- Остальные получают статус `DEFERRED_BY_REPLAY_BUDGET`.

## Почему это важно
Раньше 94 execution превращались в 94 replay cases, а каждый case мог дать несколько live-запросов: baseline, mutation, repeat, cross-account. Это перегружало полигон.

Теперь replay работает так:

```text
много execution results
→ сортировка по impact
→ top 5 в активный replay
→ остальные deferred
```

## Проверка
Добавлен тест:

```text
94 execution results → replay берет 5 → 89 получает DEFERRED_BY_REPLAY_BUDGET
```

Файл теста:

```text
tests/nexus/test_step49_replay_priority_budget.py
```

Команда:

```powershell
pytest tests\nexus\test_step49_replay_priority_budget.py -q
```
