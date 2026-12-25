"""Вікно програми: Edge або Chrome у режимі `--app` — без адресного рядка й вкладок.

Навіщо: .exe має виглядати як звичайна програма, а не як ще одна вкладка браузера. Новий
рушій не потрібен — Edge є в кожному Windows 10/11, а Chromium-браузери вміють `--app=<url>`.

* Окремий профіль браузера в теці даних Varta (`browser-profile/`): не чіпаємо профіль
  користувача, його cookies і розширення, і наш процес браузера живе рівно стільки, скільки вікно.
* Закриття вікна зупиняє сервер. Сторінка раз на 2 с шле «серцебиття»; якщо його немає 8 с
  (або 3 с, коли процес браузера вже вийшов) — виходимо. Лише процесу не досить: Edge іноді
  перезапускає себе чи передає вікно іншому своєму процесу, а сторінка при цьому живе.
* Якщо такого браузера немає — повертаємо None, і програма відкриває браузер за замовчуванням.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

HEARTBEAT_INTERVAL_S = 2  # так часто сторінка шле серцебиття (див. ui/static/app.js)
HEARTBEAT_STALE_S = 8  # стільки без серцебиття — вікно закрите (з запасом на перезавантаження)
PROCESS_GONE_STALE_S = 3  # процес браузера вийшов і серцебиття немає стільки — вікно закрите
FIRST_BEAT_TIMEOUT_S = 60  # без жодного серцебиття й живого браузера — відкриваємо звичайний
PROFILE_DIR = "browser-profile"

# Шляхи Windows: спершу Edge (є в системі завжди), потім Chrome. Відносно змінних середовища,
# бо Program Files буває на іншому диску.
_WINDOWS_CANDIDATES = [
    ("ProgramFiles(x86)", r"Microsoft\Edge\Application\msedge.exe"),
    ("ProgramFiles", r"Microsoft\Edge\Application\msedge.exe"),
    ("LOCALAPPDATA", r"Microsoft\Edge\Application\msedge.exe"),
    ("ProgramFiles", r"Google\Chrome\Application\chrome.exe"),
    ("ProgramFiles(x86)", r"Google\Chrome\Application\chrome.exe"),
    ("LOCALAPPDATA", r"Google\Chrome\Application\chrome.exe"),
]
_MAC_CANDIDATES = [
    "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/Applications/Chromium.app/Contents/MacOS/Chromium",
]
_POSIX_NAMES = [
    "microsoft-edge",
    "microsoft-edge-stable",
    "google-chrome",
    "chromium",
    "chromium-browser",
]


def find_app_browser(
    *,
    platform: str = sys.platform,
    env: Mapping[str, str] | None = None,
    is_file: Callable[[str], bool] = os.path.isfile,
    which: Callable[[str], str | None] = shutil.which,
) -> Path | None:
    """Шлях до Edge або Chrome, які вміють `--app`; None — такого браузера немає."""
    env = os.environ if env is None else env
    if platform == "win32":
        for var, rel in _WINDOWS_CANDIDATES:
            base = env.get(var)
            if base and is_file(candidate := os.path.join(base, rel)):
                return Path(candidate)
        names = ["msedge", "chrome"]
    elif platform == "darwin":
        for candidate in _MAC_CANDIDATES:
            if is_file(candidate):
                return Path(candidate)
        names = []
    else:
        names = _POSIX_NAMES
    for name in names:
        if found := which(name):
            return Path(found)
    return None


def browser_command(browser: Path, url: str, profile: Path) -> list[str]:
    """Аргументи запуску вікна програми. Лише список — без оболонки й підстановок."""
    return [
        str(browser),
        f"--app={url}",
        f"--user-data-dir={profile}",
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-background-mode",  # інакше Edge лишається у фоні після закриття вікна
        "--window-size=1200,820",
    ]


def launch(command: list[str]) -> subprocess.Popen[bytes]:
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)  # жодного чорного вікна на Windows
    return subprocess.Popen(  # noqa: S603 — шлях до браузера знайдено нами, аргументи — список
        command,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        creationflags=flags,
    )


def focus_window(pid: int) -> bool:
    """Показати видиме вікно процесу браузера (лише Windows). False — вікна не знайдено.

    Викликає ДРУГИЙ запуск програми: він щойно стартував від подвійного клацання, тож Windows
    дозволяє йому перемкнути фокус (фоновому серверу — ні).
    """
    if sys.platform != "win32":
        return False
    import ctypes
    from ctypes import wintypes

    user32: Any = getattr(ctypes, "windll").user32  # noqa: B009 — windll є лише на Windows
    found: list[int] = []

    @ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
    def visit(hwnd: int, _param: int) -> bool:
        owner = wintypes.DWORD()
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(owner))
        if (
            owner.value == pid
            and user32.IsWindowVisible(hwnd)
            and user32.GetWindowTextLengthW(hwnd)
        ):
            found.append(hwnd)
            return False  # перше видиме вікно з заголовком — нам досить
        return True

    user32.EnumWindows(visit, 0)
    if not found:
        return False
    user32.ShowWindow(found[0], 9)  # SW_RESTORE: якщо згорнуте
    # Windows може відмовити у фокусі (тоді блимає кнопка на панелі завдань) — вікно все одно
    # знайдено й показано, тож друге не відкриваємо.
    user32.SetForegroundWindow(found[0])
    return True


@dataclass
class WindowWatch:
    """Чи закрите вікно програми. Чиста логіка без потоків — щоб її легко тестувати."""

    started: float = field(default_factory=time.monotonic)
    last_beat: float | None = None
    last_poll: float | None = None
    resume_until: float = 0

    def poll_closed(self, now: float, process_alive: bool) -> bool:
        """Після паузи самого спостерігача даємо живому браузеру час на відповідь."""
        previous = self.started if self.last_poll is None else self.last_poll
        self.last_poll = now
        if process_alive and now - previous > HEARTBEAT_STALE_S:
            self.resume_until = now + HEARTBEAT_STALE_S
        if process_alive and now < self.resume_until:
            return False
        return self.window_closed(now, process_alive)

    def page_open(self, now: float) -> bool:
        """Сторінка у вікні жива (серцебиття свіже) — друге вікно не потрібне."""
        return self.last_beat is not None and now - self.last_beat <= HEARTBEAT_STALE_S

    def beat(self, now: float | None = None) -> None:
        self.last_beat = time.monotonic() if now is None else now

    def browser_failed(self, now: float, process_alive: bool) -> bool:
        """Сторінка так і не відповіла, а процес браузера вже вийшов — вікно не відкрилося."""
        return (
            self.last_beat is None
            and not process_alive
            and now - self.started > FIRST_BEAT_TIMEOUT_S
        )

    def window_closed(self, now: float, process_alive: bool) -> bool:
        if self.last_beat is None:
            return False  # сторінка ще вантажиться (або див. browser_failed)
        silent = now - self.last_beat
        if not process_alive and silent > PROCESS_GONE_STALE_S:
            # Процес вийшов І сторінка мовчить — вікно закрили. Сам вихід процесу ще нічого не
            # означає: Edge буває перезапускає себе або передає вікно іншому своєму процесу.
            return True
        return silent > HEARTBEAT_STALE_S
