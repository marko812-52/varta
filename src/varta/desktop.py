"""Застосунок для робочого столу: подвійне клацання — і інтерфейс відкривається у вікні програми.

* Вікно програми — Edge або Chrome у режимі `--app` з окремим профілем (див. `app_window.py`);
  закриття вікна зупиняє сервер. Немає такого браузера або `--no-window` — як раніше,
  вкладка в браузері за замовчуванням.

* Сервер інтерфейсу працює у фоновому потоці на 127.0.0.1, як `audit ui`.
* Замість Ctrl+C (терміналу немає) — іконка в треї: «Відкрити Varta»,
  «Зупинити всі скани», «Вийти». Якщо трею немає (деякі оточення Linux) або не встановлено
  `varta[desktop]`, програма працює як звичайна консольна.
* Один екземпляр: повторний запуск не стартує другий сервер, а просить перший відкрити вкладку.
  У файлі стану лежать лише pid, порт і окремий ключ «розбудити»; токен сесії на диск
  НЕ пишеться ніколи — його знає тільки процес і вкладка браузера.
* Звіти й дозволи — у теці даних користувача (див. `paths.py`), логи — там само в `logs/`:
  у .exe без консолі stdout і stderr немає.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import logging
import logging.handlers
import os
import secrets
import subprocess
import sys
import threading
import time
import webbrowser
from pathlib import Path
from typing import Any

import httpx

from varta import __version__
from varta.app_window import (
    PROFILE_DIR,
    WindowWatch,
    browser_command,
    find_app_browser,
    focus_window,
    launch,
)
from varta.config import Settings
from varta.paths import app_home, user_data_dir
from varta.ui.server import WAKE_HEADER, UiOptions, UiServer

log = logging.getLogger("varta.desktop")

RUNTIME_FILE = "desktop.json"
START_TIMEOUT_S = 20
TRAY_STOP_REASON = "натиснуто «Зупинити всі скани» в треї"


def _ensure_streams() -> None:
    """У .exe без консолі sys.stdout і sys.stderr — None, і будь-який print() падав би."""
    if sys.stdout is None:
        sys.stdout = open(os.devnull, "w", encoding="utf-8")  # noqa: SIM115 — до кінця процесу
    if sys.stderr is None:
        sys.stderr = open(os.devnull, "w", encoding="utf-8")  # noqa: SIM115


def _setup_logging(home: Path) -> Path:
    folder = home / "logs"
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / "desktop.log"
    handler = logging.handlers.RotatingFileHandler(
        path, maxBytes=1_000_000, backupCount=2, encoding="utf-8"
    )
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
    root = logging.getLogger()
    root.addHandler(handler)
    root.setLevel(logging.INFO)
    return path


# --- один екземпляр -------------------------------------------------------------------


def read_runtime(path: Path) -> dict[str, Any] | None:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict) or not isinstance(data.get("port"), int):
        return None
    if not isinstance(data.get("nonce"), str):
        return None
    return data


def write_runtime(path: Path, port: int, nonce: str) -> None:
    data = {"pid": os.getpid(), "port": port, "nonce": nonce, "version": __version__}
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data), encoding="utf-8")
    if os.name != "nt":
        tmp.chmod(0o600)  # ключ «розбудити» — лише для власника файлу
    tmp.replace(path)


def remove_runtime(path: Path, nonce: str) -> None:
    """Видаляємо файл стану, лише якщо він наш (інакше зіпсували б інший екземпляр)."""
    data = read_runtime(path)
    if data is not None and data.get("nonce") == nonce:
        with contextlib.suppress(OSError):
            path.unlink()


def _post_wake(data: dict[str, Any], *, new_window: bool) -> dict[str, Any] | None:
    try:
        # trust_env=False: системний проксі не повинен перехоплювати запит до 127.0.0.1.
        response = httpx.post(
            f"http://127.0.0.1:{data['port']}/__desktop/wake" + ("?new=1" if new_window else ""),
            headers={WAKE_HEADER: data["nonce"]},
            timeout=3,
            trust_env=False,
        )
    except httpx.HTTPError:
        return None  # файл лишився від програми, що впала, — запускаємося заново
    if response.status_code != 200:
        return None
    with contextlib.suppress(ValueError):
        body = response.json()
        if isinstance(body, dict):
            return body
    return {}


def wake_existing(path: Path, focus: Any = focus_window) -> bool:
    """Якщо програма вже працює — показуємо її вікно (або просимо відкрити) й повертаємо True."""
    data = read_runtime(path)
    if data is None:
        return False
    info = _post_wake(data, new_window=False)
    if info is None:
        return False
    pid = info.get("window_pid")
    if isinstance(pid, int) and not focus(pid):
        _post_wake(data, new_window=True)  # вікно не знайшлось — хай відкриє нове
    return True


# --- застосунок ---------------------------------------------------------------------------


class DesktopApp:
    def __init__(
        self,
        settings: Settings,
        runtime_file: Path,
        *,
        browser: Path | None = None,
        profile: Path | None = None,
    ) -> None:
        self.runtime_file = runtime_file
        self.nonce = secrets.token_urlsafe(24)
        self.quit_event = threading.Event()
        # Вікно програми — лише якщо знайдено Edge/Chrome; інакше браузер за замовчуванням.
        self.browser = browser
        self.profile = profile or runtime_file.parent / PROFILE_DIR
        self.watch = WindowWatch() if browser else None
        self.window: subprocess.Popen[bytes] | None = None
        self.server = UiServer(
            settings,
            options=UiOptions(
                wake_nonce=self.nonce,
                on_wake=self.wake,
                on_quit=self.quit,
                on_heartbeat=self.watch.beat if self.watch else None,
            ),
            quiet_logs=True,
        )

    def open_browser(self) -> None:
        if self.browser is not None and self.watch is not None:
            try:
                process = launch(browser_command(self.browser, self.server.url, self.profile))
            except OSError:
                log.exception("вікно програми не відкрилось — відкриваю браузер за замовчуванням")
                self._fallback_to_default_browser()
                return
            if self.window is None:
                self.window = process  # другий запуск лише передає вікно першому процесу
            return
        # Окремий потік: webbrowser.open інколи думає секунду-дві, а кличуть нас із циклу подій.
        threading.Thread(target=webbrowser.open, args=(self.server.url,), daemon=True).start()

    def wake(self, new_window: bool = False) -> dict[str, int] | None:
        """Другий запуск. Вікно вже відкрите — повертаємо pid, щоб той запуск вивів його вперед."""
        watch, window = self.watch, self.window
        if (
            not new_window
            and watch is not None
            and window is not None
            and window.poll() is None
            and watch.page_open(time.monotonic())
        ):
            return {"window_pid": window.pid}
        self.open_browser()
        return None

    def _fallback_to_default_browser(self) -> None:
        self.browser = None
        self.watch = None
        self.server.options.on_heartbeat = None
        self.open_browser()

    def window_alive(self) -> bool:
        return self.window is not None and self.window.poll() is None

    def _watch_window(self) -> None:
        """Раз на секунду: чи не закрили вікно. Закрили — виходимо, як після «Вийти»."""
        while not self.quit_event.wait(1):
            watch = self.watch
            if watch is None:
                return
            now, alive = time.monotonic(), self.window_alive()
            if watch.browser_failed(now, alive):
                log.warning("вікно програми не відповіло — відкриваю браузер за замовчуванням")
                self._fallback_to_default_browser()
                return
            if watch.window_closed(now, alive):
                log.info("вікно програми закрито — зупиняю сервер")
                self.quit()
                return

    def close_window(self) -> None:
        if self.window_alive() and self.window is not None:
            with contextlib.suppress(OSError):
                self.window.terminate()  # профіль наш, тож закриваємо лише свій процес браузера

    def stop_scans(self) -> None:
        self.server.stop_all_scans(TRAY_STOP_REASON)

    def quit(self) -> None:
        self.quit_event.set()

    def _serve(self) -> None:
        try:
            self.server.run()
        except BaseException:
            log.exception("сервер інтерфейсу зупинився з помилкою")
        finally:
            self.quit_event.set()  # без сервера іконка в треї не має сенсу

    def run(self) -> int:
        thread = threading.Thread(target=self._serve, name="varta-ui", daemon=True)
        thread.start()
        for _ in range(START_TIMEOUT_S * 10):
            if self.server.started or self.quit_event.is_set():
                break
            self.quit_event.wait(0.1)
        if not self.server.started:
            log.error("інтерфейс не запустився за %s с", START_TIMEOUT_S)
            return 1
        write_runtime(self.runtime_file, self.server.port, self.nonce)
        log.info("varta %s працює на 127.0.0.1:%s", __version__, self.server.port)
        self.open_browser()
        if self.watch is not None:
            threading.Thread(target=self._watch_window, name="varta-window", daemon=True).start()
        try:
            if not run_tray(self):
                run_console(self)
        finally:
            self.server.stop_all_scans("програму закрито")
            self.server.request_exit()
            thread.join(timeout=20)  # lifespan зупиняє скани й чекає їх до 10 с
            self.close_window()
            remove_runtime(self.runtime_file, self.nonce)
        return 0


def run_tray(app: DesktopApp) -> bool:
    """Іконка в треї на головному потоці (macOS інакше не вміє). False — трею немає."""
    try:
        import pystray

        from varta.icon import draw_icon
    except Exception:  # немає pystray/Pillow або бекенду трею
        log.info("трей недоступний — працюю в консольному режимі", exc_info=True)
        return False

    icon = pystray.Icon(
        "varta",
        draw_icon(64),
        "Varta — відкритий аудитор безпеки",
        menu=pystray.Menu(
            pystray.MenuItem("Відкрити Varta", lambda: app.open_browser(), default=True),
            pystray.MenuItem("Зупинити всі скани", lambda: app.stop_scans()),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem("Вийти", lambda: app.quit()),
        ),
    )

    def watch_quit() -> None:
        app.quit_event.wait()
        icon.stop()  # «Вийти» в меню, кнопка в інтерфейсі або падіння сервера

    def setup(tray: Any) -> None:
        tray.visible = True
        threading.Thread(target=watch_quit, name="varta-quit", daemon=True).start()
        with contextlib.suppress(Exception):  # не всі бекенди вміють сповіщення
            tray.notify("Працюю у фоні. Закрити — «Вийти» в меню цієї іконки.", "varta")

    try:
        icon.run(setup=setup)
    except Exception:
        log.exception("трей не запустився — працюю в консольному режимі")
        return False
    return True


def run_console(app: DesktopApp) -> None:
    print(f"varta {__version__}: {app.server.url}", flush=True)
    print("Посилання містить токен сесії — не діліться ним. Зупинити: Ctrl+C.", flush=True)
    try:
        while not app.quit_event.wait(0.5):
            pass
    except KeyboardInterrupt:
        pass


def _log_uncaught(kind: type[BaseException], value: BaseException, tb: Any) -> None:
    log.critical("неперехоплена помилка", exc_info=(kind, value, tb))


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(
        prog="varta-app", description="Varta: застосунок для робочого столу"
    )
    parser.add_argument(
        "--no-window",
        action="store_true",
        help="Без вікна програми: відкрити інтерфейс у браузері за замовчуванням",
    )
    args = parser.parse_args(argv)
    _ensure_streams()
    home = app_home(desktop=True) or user_data_dir()  # VARTA_HOME має пріоритет
    home.mkdir(parents=True, exist_ok=True)
    _setup_logging(home)
    sys.excepthook = _log_uncaught  # у .exe без консолі помилки інакше зникли б безслідно
    runtime = home / RUNTIME_FILE
    if wake_existing(runtime):
        log.info("програма вже працює — показав її вікно")
        return
    settings = Settings(
        reports_dir=home / "reports",
        permits_dir=home / "permits",
        data_dir=home / "data",
        key_dir=home,
    )
    browser = None if args.no_window else find_app_browser()
    if browser is None and not args.no_window:
        log.info("Edge/Chrome не знайдено — відкриваю браузер за замовчуванням")
    sys.exit(DesktopApp(settings, runtime, browser=browser, profile=home / PROFILE_DIR).run())


if __name__ == "__main__":
    main()
