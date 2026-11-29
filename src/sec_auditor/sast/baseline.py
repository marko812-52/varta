"""Базова лінія: «ці знахідки вже відомі й прийняті — не показувати їх знову».

Файл — JSON, лише відбитки (`stable_id`: правило + файл + замаскований рядок, без номера рядка,
тож зсув коду baseline не ламає). Ні коду, ні значень у ньому немає.

    {"tool": "sec-auditor", "version": 1, "findings": ["3f0c…", "a91b…"]}

Перевірка лише читає baseline: або `.sec-auditor-baseline.json` у корені проєкту (його кладе
сама людина), або файл з `--baseline`. Записати поточні знахідки в baseline можна лише в файл
ПОЗА перевірюваною папкою (`audit code … --write-baseline шлях`) — папка лишається незмінною.
"""

from __future__ import annotations

import json
from pathlib import Path

from sec_auditor.code.files import ProjectTree

FILE_NAME = ".sec-auditor-baseline.json"
MAX_BYTES = 5_000_000
MAX_ENTRIES = 100_000


class BaselineError(ValueError):
    """Файл baseline зіпсовано — тоді нічого не приховуємо (і кажемо про це)."""


def parse(text: str) -> frozenset[str]:
    try:
        data = json.loads(text)
    except ValueError:
        raise BaselineError("baseline — не JSON") from None
    items = data.get("findings") if isinstance(data, dict) else None
    if not isinstance(items, list) or len(items) > MAX_ENTRIES:
        raise BaselineError("у baseline немає списку findings (чи він завеликий)")
    return frozenset(str(i)[:64] for i in items if isinstance(i, str))


def load(tree: ProjectTree, explicit: Path | None) -> tuple[frozenset[str], str | None]:
    """(відбитки, звідки взято). Без файлу — порожньо."""
    if explicit is not None:
        if explicit.stat().st_size > MAX_BYTES:
            raise BaselineError("baseline завеликий")
        return parse(explicit.read_text(encoding="utf-8")), str(explicit)
    for file in tree.files():
        if file.rel == FILE_NAME:
            text = tree.read_text(file, limit=MAX_BYTES)
            if text is None:
                raise BaselineError("baseline не прочитано")
            return parse(text), FILE_NAME
    return frozenset(), None


def dump(ids: list[str]) -> str:
    return (
        json.dumps({"tool": "sec-auditor", "version": 1, "findings": sorted(set(ids))}, indent=1)
        + "\n"
    )
