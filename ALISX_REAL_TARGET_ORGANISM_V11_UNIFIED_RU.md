# ALISX v11 unified organism

Сделано под твои требования:

- `.env` создаёшь сам.
- зависимости ставишь сам.
- браузеры открываешь сам.
- логинишься сам.
- система только подключается к `9222` и `9333`.
- система проверяет `.env` и CDP перед стартом.
- система ждёт, пока ты соберёшь контур реальными действиями.
- после ENTER запускается весь организм, не отдельный блок.

Единая команда:

```powershell
.\RUN_ORGANISM_WINDOWS.ps1
```

Команда внутри:

```powershell
alisx-pipeline organism
```

Путь организма:

```text
preflight -> capture actors -> workflow ingest -> object corpus -> attack matrix -> verifier -> report
```

Скрипт не устанавливает зависимости и не открывает Chrome.
