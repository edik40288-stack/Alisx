# ALIS X — Step43: исправление шагов 4–7 поверх Step42

Сделано поверх `alisx_step42_first3_binding_executor_replay_fix.zip`. Первые 3 шага не переписывались; эта ZIP закрывает вторую часть.

## 4. Proof понижает READY без execution/replay

Изменено в существующих модулях:
- `alisx/nexus/proof_convergence_engine.py`
- `alisx/nexus/proof_v3/engine.py`

Что теперь происходит:
- proof thread не получает `DETERMINISTIC_PROOF_READY`, `SAFE_BOUNDARY_READY` или `MAX_POWER_EXECUTION_READY`, если нет реального `EXECUTION_RESULTS.status == EXECUTED`;
- если execution отсутствует — статус `BLOCKED_NO_EXECUTION`;
- если execution есть, но stable replay нет — статус `HYPOTHESIS_ONLY` / `BLOCKED_NO_STABLE_REPLAY`;
- `confirmed_ready_count` больше не растёт от одних планов/гипотез.

## 5. Гипотезы остаются, массовый расстрел убран

Изменено в существующих модулях:
- `alisx/nexus/organism_action_gate.py`
- `alisx/nexus/hypothesis_pool.py`
- используется уже существующий `permission_for()` из `golden_pipeline.py` для `unified_executor`.

Что теперь происходит:
- hypothesis engines могут генерировать много идей;
- `HYPOTHESIS_POOL.json` хранит широкую гипотезную картину;
- `HYPOTHESIS_POOL_ACTIVE_TASKS.json` ограничен маленьким batch по умолчанию `3`;
- если executor/replay показали провал (`executed=0`, `blocked>0`, `case_count>0`, `stable=0`), action gate переводит режим в `controlled_human_execution`;
- `unified_executor` получает `max_targets=3`, а не сотни задач.

## 6. Mutation builders для сложных body

Изменено в существующих модулях:
- `alisx/nexus/mutation/header_mutator.py`
- `alisx/nexus/mutation/mutation_plan.py`

Что теперь происходит:
- multipart/form-data `Content-Type` не мутируется как обычная строка;
- mutation stage gate проверяет соответствие `Content-Type boundary` и body;
- если body/header multipart повреждены, candidate получает kill reason:
  - `UNSAFE_MULTIPART_BODY_MUTATION`
  - `MULTIPART_BOUNDARY_MISMATCH`
  - `MULTIPART_BOUNDARY_NOT_IN_BODY`
- такие candidates не должны уходить в executor и создавать мусорные `400 Expected boundary character...`.

## 7. Усилены contracts внутри golden pipeline

Исправлено через уже существующие точки:
- `organism_action_gate.permission_for()` теперь знает `unified_executor`;
- `hypothesis_pool` разделяет широкие гипотезы и маленький executable batch;
- `replay_harness` из Step42 берёт только executed results;
- `proof_convergence` теперь принимает только execution+replay-stable как READY;
- `proof_v3` понижает proof stage до `hypothesis_only` / `blocked_no_execution`, если нет канонической цепочки.

Цепочка теперь жёстче:

```text
mutation bound candidate
→ guarded_executor EXECUTED/BLOCKED with reason
→ replay only EXECUTED
→ proof READY only execution+stable replay
→ hypothesis expansion allowed, execution batch capped
```

## Проверки

- `python -m compileall -q alisx tests` — PASS
- `pytest tests/nexus -q` — 48 passed
- `pytest tests/test_canonical_policy_authority.py tests/executor/test_global_outbound_gateway.py tests/core/test_human_pacing_rate_control.py tests/core/test_execution_artifact_contract.py tests/pipeline/test_unified_pipeline_smoke.py -q` — 15 passed
- Новые тесты: `tests/nexus/test_step43_runtime_contracts.py` — 4 passed
