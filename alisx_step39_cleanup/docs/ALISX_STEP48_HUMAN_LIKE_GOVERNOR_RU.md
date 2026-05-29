# ALIS X Step48 — Human-like execution governor

Цель шага: исправить первый пункт плана без добавления нового слоя.

## Что изменено

Изменён существующий слой `alisx/nexus/hypothesis_pool.py`.

Теперь `MAX_POWER` означает глубину и покрытие, но не пулемёт:

- `HYPOTHESIS_POOL.json` сохраняет широкое покрытие гипотез и все bug-class задачи;
- `HYPOTHESIS_POOL_ACTIVE_TASKS.json` отдаёт в реальное исполнение только human-sized batch;
- по умолчанию active batch = `ALISX_HUMAN_EXECUTION_BATCH`, обычно 3;
- все 10 bug classes остаются видимыми для покрытия, но execution-router получает только маленькую активную пачку.

## Почему так

Раньше при `MAX_POWER=true` hypothesis pool мог вернуть сотни executable tasks, затем `brain_to_hands_router` одобрял их пачкой, и полигон получал автоматический расстрел.

Теперь разделены два понятия:

- broad hypothesis coverage — широкое мышление;
- active execution batch — маленький человеческий шаг.

## Проверки

- `tests/nexus/test_step48_human_like_governor.py` — 2 passed
- профильные governor/bugclass tests — 29 passed
- проект по частям — 480 passed, 2 deprecation warnings

Полный `pytest -q` в этой среде упирался в долгий teardown/ожидание, поэтому проект проверен по директориям и профильным наборам.
