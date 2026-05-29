# ALISX Runbook

## Главный запуск

```bash
python scripts/alisx.py unified --profile safe-authenticated
```

Эквивалентный package-style запуск:

```bash
python -m alisx.cli unified --profile safe-authenticated
```

## Профили

- `safe-passive` — dry-run/passive only, без active execution.
- `safe-authenticated` — authenticated safe checks, active/destructive flags выключены.
- `full-authorized-own-accounts` — только для явно разрешённых собственных аккаунтов; включает local evidence и state-changing gates через env/profile.
- `benchmark` — dry-run на seed data.
- `regression` — dry-run для стабильной регрессии.

## CLI

```bash
python scripts/alisx.py unified --profile safe-authenticated
python scripts/alisx.py unified --profile full-authorized-own-accounts
python scripts/alisx.py benchmark run
python scripts/alisx.py report build
```

## Env sections

`.env.example` разделён на:

1. `scope`
2. `identities`
3. `safety`
4. `engine budgets`
5. `evidence`
6. `reports`

Перед стартом CLI валидирует профиль и env. Active/state-changing режимы не включаются случайно: `ALISX_AUTHORIZED_ACTIVE_MODE=true` и `ALISX_ALLOW_STATE_CHANGING_TESTS=true` принимаются только с профилем `full-authorized-own-accounts`.

## Safety invariant

Ни один engine не должен выполнять request напрямую. Правильная цепочка:

```text
engine -> SafetyGate -> UnifiedExecutor -> ReplayValidator -> EvidenceEvaluator -> DecisionEngine
```

## Outputs

Один запуск должен создать/обновить:

- reports directory
- evidence directory
- final decisions JSON

`CONFIRMED` попадает в отчёт только при evidence refs и финальном решении DecisionEngine.

### Seed data path UX

`--seed-data` accepts either a directory containing `*.json` request artifacts or a single JSON file such as `seed_data/requests.json`. `--seed-data-dir` is kept as a readable alias for directory-style usage, but both flags resolve to the same canonical input path.
