# ALISX One Command Run

Главная команда Windows:

```powershell
.\RUN_ALISX_ONE_COMMAND_WINDOWS.ps1
```

Она запускает единый организм:

1. проверяет/создаёт `.env`;
2. ставит зависимости в `.venv`;
3. открывает или использует Chrome A на `9222` и Chrome B на `9333`;
4. запускает `alisx-pipeline one-command`;
5. внутри выполняется: preflight → capture actors → workflow ingest → professional matrix → verifier/report;
6. результаты пишутся в `out/stage2/professional_real_matrix_v9` и `out/stage3`.

Проверка без реальной цели:

```powershell
.\RUN_ALISX_ONE_COMMAND_SELFTEST_WINDOWS.ps1
```

Она должна пройти benchmark и завершиться кодом 0.
