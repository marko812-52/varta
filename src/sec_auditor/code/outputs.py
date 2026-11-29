"""Куди писати результати перевірки папки: ЗАВЖДИ поза нею.

Перевірка коду — лише читання. Звіт, аудит-лог, SBOM, кеш OSV, згоди й ключ відбитків не
повинні опинитися в папці, яку перевіряємо: інакше ми б змінили чужий проєкт (і, можливо,
поклали службові файли в його git). Типова тека звітів у режимі розробки — `./reports` у
поточній теці, тож `uv run audit code .` з теки проєкту потрапив би саме туди.

* `clashes()` — які з тек програми лежать усередині перевірюваної папки (для планувальника:
  такий план він не побудує, хоч би звідки прийшов запит — CLI, розмова чи застосунок);
* `relocated()` — для CLI: якщо людина НЕ вказувала теки явно, переносимо їх у профіль
  користувача і кажемо про це.
"""

from __future__ import annotations

import os
from pathlib import Path

from sec_auditor.config import Settings
from sec_auditor.paths import profile_dir

_LABELS = {
    "reports_dir": "тека звітів",
    "data_dir": "тека службових даних",
    "key_dir": "ключ відбитків секретів",
}


def is_inside(path: Path, root: Path) -> bool:
    """Чи `path` — це `root` або щось усередині нього (без урахування регістру на Windows)."""
    a = os.path.normcase(os.path.abspath(path))
    b = os.path.normcase(os.path.abspath(root))
    try:
        return os.path.commonpath([a, b]) == b
    except ValueError:  # різні диски
        return False


def _resolved(path: Path) -> Path:
    try:
        return path.expanduser().resolve()
    except OSError:
        return Path(os.path.abspath(path.expanduser()))


def clashes(settings: Settings, root: Path) -> list[str]:
    """Назви тек програми, що лежать у папці `root` (порожньо — усе гаразд)."""
    real_root = _resolved(root)
    found = []
    for attr, label in _LABELS.items():
        if is_inside(_resolved(getattr(settings, attr)), real_root):
            found.append(f"{label} ({getattr(settings, attr)})")
    return found


def relocated(
    settings: Settings, roots: list[Path], *, explicit: set[str]
) -> tuple[Settings, list[str]]:
    """Перенести неявні теки, що потрапили в перевірювану папку, у профіль користувача.

    `explicit` — які теки людина вказала сама (`--out`, `--data`): їх не чіпаємо, і
    планувальник потім чесно відмовить. Повертає нові налаштування й пояснення для людини.
    """
    home = profile_dir()
    updates: dict[str, Path] = {}
    notes: list[str] = []
    for attr in ("reports_dir", "data_dir", "key_dir"):
        if attr in explicit:
            continue
        current = getattr(settings, attr)
        if not any(is_inside(_resolved(current), _resolved(r)) for r in roots):
            continue
        target = (
            home if attr == "key_dir" else home / ("reports" if attr == "reports_dir" else "data")
        )
        if any(is_inside(_resolved(target), _resolved(r)) for r in roots):
            continue  # профіль теж у цій папці — нехай планувальник відмовить
        updates[attr] = target
        notes.append(f"{_LABELS[attr]}: {target} (типова була всередині папки, яку перевіряю)")
    if not updates:
        return settings, []
    return settings.model_copy(update=updates), notes
