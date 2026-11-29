"""Де програма зберігає звіти, дозволи й службові файли.

* Під час розробки (`uv run audit …`) — як і раніше, у поточній теці: `reports/`, `permits/`.
* Якщо задано змінну `SEC_AUDITOR_HOME` (Docker-образ, тести) — у цій теці.
* Застосунок для робочого столу (.exe, .app) не знає, з якої теки його запустили, тому бере
  стандартну теку даних користувача:
  Windows — `%LOCALAPPDATA%\\sec-auditor`, macOS — `~/Library/Application Support/sec-auditor`,
  Linux — `$XDG_DATA_HOME/sec-auditor` (типово `~/.local/share/sec-auditor`).

Окремої бібліотеки (platformdirs) не беремо: правил лише три, і так їх видно в одному місці.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

APP_NAME = "sec-auditor"
HOME_ENV = "SEC_AUDITOR_HOME"


def user_data_dir() -> Path:
    """Стандартна тека даних користувача для цієї ОС."""
    if sys.platform == "win32":
        base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        return Path(base) / APP_NAME
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / APP_NAME
    base = os.environ.get("XDG_DATA_HOME") or str(Path.home() / ".local" / "share")
    return Path(base) / APP_NAME


def app_home(*, desktop: bool = False) -> Path | None:
    """Тека програми: зі змінної середовища, для застосунку — тека користувача, інакше None."""
    env = os.environ.get(HOME_ENV)
    if env:
        return Path(env).expanduser()
    return user_data_dir() if desktop else None


def profile_dir() -> Path:
    """Тека в ПРОФІЛІ користувача — ніколи не поточна тека й не папка проєкту.

    Тут лежить ключ відбитків секретів (`secret-salt`): він має бути один на встановлення і не
    потрапити в репозиторій разом із кодом, навіть якщо програму запустили з теки проєкту.
    """
    env = os.environ.get(HOME_ENV)
    return Path(env).expanduser() if env else user_data_dir()


def default_dir(name: str, *, desktop: bool = False) -> Path:
    """`reports` / `permits`: усередині теки програми або (без неї) відносно поточної теки."""
    home = app_home(desktop=desktop)
    return home / name if home is not None else Path(name)


# Типові теки для команд CLI (обчислюються один раз під час імпорту).
REPORTS_DIR = default_dir("reports")
PERMITS_DIR = default_dir("permits")
DATA_DIR = default_dir("data")
