"""Перевірки локальної папки проєкту (етап 5): залежності, вразливості, секрети.

Усе — лише читання файлів і `git log` у папці, яку вказала сама людина. Менеджери пакетів не
запускаються, код проєкту не виконується, жоден файл не змінюється. Назовні (OSV.dev, deps.dev)
ідуть лише назви й версії пакетів — і лише зі згоди.
"""

from __future__ import annotations

from typing import Any

from sec_auditor.models import Evidence


def file_evidence(location: str, summary: str, data: dict[str, Any] | None = None) -> Evidence:
    """Доказ «прочитано з файлу»: джерело — сам файл (без номера рядка, щоб два рядки одного
    файлу не вважались двома незалежними спостереженнями)."""
    path = location.rsplit(":", 1)[0] if location.rsplit(":", 1)[-1].isdigit() else location
    return Evidence(source=f"file:{path}", summary=summary, data=data or {})
