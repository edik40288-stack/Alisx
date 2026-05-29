from __future__ import annotations

import json
from pathlib import Path
from typing import Any

REPORT_HINTS: dict[str, tuple[str, str]] = {
    "REPLAY_HARNESS": ("Проверяет повторяемость доказательств: baseline → mutation → repeat → cross-account.", "Здесь видно, почему finding можно или нельзя доверять: какие шаги выполнились, какие статусы вернулись, где потерялась сессия/тело/headers."),
    "EXECUTION_RESULTS": ("Результаты реального выполнения выбранных mutation/execution задач.", "Показывает URL, метод, headers/body, статус ответа, preview тела и сигнал impact."),
    "PIPELINE_AUDIT": ("Аудит качества захваченного трафика и готовности пайплайна.", "Показывает сколько запросов, ролей, GraphQL, high-value endpoints и какие отчёты/этапы отсутствуют."),
    "FULL_AUTO_SUMMARY": ("Итог полного auto/organism запуска.", "Показывает стадии, ошибки, подтверждения, качество и дальнейшие действия."),
    "FINAL_DECISIONS": ("Финальные решения Decision Engine.", "Показывает какие кандидаты подтверждены, какие нет, и почему."),
    "MUTATION_ENGINE": ("Кандидаты мутаций.", "Показывает что именно мутируется, какой request взят за основу, какие headers/body сохраняются."),
    "PROOF_INDEX": ("Индекс доказательств.", "Показывает какие proof-файлы существуют и к каким findings относятся."),
}

DEFAULT_PURPOSE = "Служебный артефакт ALISX, созданный одной из стадий pipeline."
DEFAULT_CONTENT = "Файл содержит машинно-читаемые данные стадии: входы, выходы, статусы, счётчики, причины и next actions."


def explain_for_path(path: Path) -> dict[str, Any]:
    stem = path.stem.upper()
    purpose, content = DEFAULT_PURPOSE, DEFAULT_CONTENT
    for key, value in REPORT_HINTS.items():
        if key in stem:
            purpose, content = value
            break
    return {
        "ru": {
            "file": path.name,
            "purpose": purpose,
            "what_it_shows": content,
            "how_to_read": "Сначала смотри status/count/error/blocked/confirmed/stable. Потом cases/results/observations. Если видишь 401/403/404 — проверь request.headers/body/source и stage.",
            "important": "Этот блок добавлен автоматически, чтобы каждый report/proof файл был понятен оператору без поиска по коду.",
        }
    }


def attach_json_description(path: str | Path) -> None:
    p = Path(path)
    if not p.exists() or p.suffix.lower() not in {".json", ".jsonl"}:
        return
    if p.suffix.lower() == ".jsonl":
        _write_sidecar(p)
        return
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        _write_sidecar(p)
        return
    info = explain_for_path(p)
    if isinstance(data, dict):
        data.setdefault("_alisx_file_info_ru", info["ru"])
    elif isinstance(data, list):
        data = {"_alisx_file_info_ru": info["ru"], "items": data}
    else:
        data = {"_alisx_file_info_ru": info["ru"], "value": data}
    p.write_text(json.dumps(data, indent=2, ensure_ascii=False, default=str), encoding="utf-8")


def _write_sidecar(path: Path) -> None:
    info = explain_for_path(path)["ru"]
    sidecar = path.with_suffix(path.suffix + ".about.md")
    sidecar.write_text(
        f"# {path.name}\n\n"
        f"**Для чего:** {info['purpose']}\n\n"
        f"**Что показывает:** {info['what_it_shows']}\n\n"
        f"**Как читать:** {info['how_to_read']}\n",
        encoding="utf-8",
    )


def annotate_tree(root: str | Path) -> dict[str, Any]:
    base = Path(root)
    count = 0
    if not base.exists():
        return {"annotated": 0, "root": str(base)}
    for p in base.rglob("*"):
        if not p.is_file():
            continue
        if p.name.endswith(".about.md"):
            continue
        if p.suffix.lower() in {".json", ".jsonl"}:
            attach_json_description(p)
            count += 1
        elif p.suffix.lower() in {".md", ".txt", ".log", ".csv"}:
            _write_sidecar(p)
            count += 1
    return {"annotated": count, "root": str(base)}


def annotate_reports_and_proofs(reports_dir: str | Path = "data/reports", proofs_dir: str | Path = "data/proofs") -> dict[str, Any]:
    reports = annotate_tree(reports_dir)
    proofs = annotate_tree(proofs_dir)
    return {"reports": reports, "proofs": proofs}
