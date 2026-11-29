"""Застосунок для робочого столу: подвійне клацання — і інтерфейс відкривається в браузері.

* Сервер інтерфейсу працює у фоновому потоці на 127.0.0.1, як `audit ui`.
* Замість Ctrl+C (терміналу немає) — іконка в треї: «Відкрити sec-auditor»,
  «Зупинити всі скани», «Вийти». Якщо трею немає (деякі оточення Linux) або не встановлено
  `sec-auditor[desktop]`, програма працює як звичайна консольна.
* Один екземпляр: повторний запуск не стартує другий сервер, а просить перший відкрити вкладку.
  У файлі стану лежать лише pid, порт і окремий ключ «розбудити»; токен сесії на диск
  НЕ пишеться ніколи — його знає тільки процес і вкладка браузера.
* Звіти й дозволи — у теці даних користувача (див. `paths.py`), логи — там само в `logs/`:
  у .exe без консолі stdout і stderr немає.
"""

from __future__ import annotations

import contextlib
import json
import logging
import logging.handlers
import os
import secrets
import sys
import threading
import webbrowser
from pathlib import Path
from typing import Any

import httpx

from sec_auditor import __version__
from sec_auditor.config import Settings
from sec_auditor.paths import app_home, user_data_dir
from sec_auditor.ui.server import WAKE_HEADER, UiOptions, UiServer

log = logging.getLogger("sec_auditor.desktop")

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


def wake_existing(path: Path) -> bool:
    """Якщо програма вже працює — просимо її відкрити вкладку й повертаємо True."""
    data = read_runtime(path)
    if data is None:
        return False
    try:
        # trust_env=False: системний проксі не повинен перехоплювати запит до 127.0.0.1.
        response = httpx.post(
            f"http://127.0.0.1:{data['port']}/__desktop/wake",
            headers={WAKE_HEADER: data["nonce"]},
            timeout=3,
            trust_env=False,
        )
    except httpx.HTTPError:
        return False  # файл лишився від програми, що впала, — запускаємося заново
    return response.status_code == 200


# --- застосунок ---------------------------------------------------------------------------


class DesktopApp:
    def __init__(self, settings: Settings, runtime_file: Path) -> None:
        self.runtime_file = runtime_file
        self.nonce = secrets.token_urlsafe(24)
        self.quit_event = threading.Event()
        self.server = UiServer(
            settings,
            options=UiOptions(wake_nonce=self.nonce, on_wake=self.open_browser, on_quit=self.quit),
            quiet_logs=True,
        )

    def open_browser(self) -> None:
        # Окремий потік: webbrowser.open інколи думає секунду-дві, а кличуть нас із циклу подій.
        threading.Thread(target=webbrowser.open, args=(self.server.url,), daemon=True).start()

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
        thread = threading.Thread(target=self._serve, name="sec-auditor-ui", daemon=True)
        thread.start()
        for _ in range(START_TIMEOUT_S * 10):
            if self.server.started or self.quit_event.is_set():
                break
            self.quit_event.wait(0.1)
        if not self.server.started:
            log.error("інтерфейс не запустився за %s с", START_TIMEOUT_S)
            return 1
        write_runtime(self.runtime_file, self.server.port, self.nonce)
        log.info("sec-auditor %s працює на 127.0.0.1:%s", __version__, self.server.port)
        self.open_browser()
        try:
            if not run_tray(self):
                run_console(self)
        finally:
            self.server.stop_all_scans("програму закрито")
            self.server.request_exit()
            thread.join(timeout=20)  # lifespan зупиняє скани й чекає їх до 10 с
            remove_runtime(self.runtime_file, self.nonce)
        return 0


def run_tray(app: DesktopApp) -> bool:
    """Іконка в треї на головному потоці (macOS інакше не вміє). False — трею немає."""
    try:
        import pystray

        from sec_auditor.icon import draw_icon
    except Exception:  # немає pystray/Pillow або бекенду трею
        log.info("трей недоступний — працюю в консольному режимі", exc_info=True)
        return False

    icon = pystray.Icon(
        "sec-auditor",
        draw_icon(64),
        "sec-auditor — відкритий аудитор безпеки",
        menu=pystray.Menu(
            pystray.MenuItem("Відкрити sec-auditor", lambda: app.open_browser(), default=True),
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
        threading.Thread(target=watch_quit, name="sec-auditor-quit", daemon=True).start()
        with contextlib.suppress(Exception):  # не всі бекенди вміють сповіщення
            tray.notify("Працюю у фоні. Закрити — «Вийти» в меню цієї іконки.", "sec-auditor")

    try:
        icon.run(setup=setup)
    except Exception:
        log.exception("трей не запустився — працюю в консольному режимі")
        return False
    return True


def run_console(app: DesktopApp) -> None:
    print(f"sec-auditor {__version__}: {app.server.url}", flush=True)
    print("Посилання містить токен сесії — не діліться ним. Зупинити: Ctrl+C.", flush=True)
    try:
        while not app.quit_event.wait(0.5):
            pass
    except KeyboardInterrupt:
        pass


def main() -> None:
    _ensure_streams()
    home = app_home(desktop=True) or user_data_dir()  # SEC_AUDITOR_HOME має пріоритет
    home.mkdir(parents=True, exist_ok=True)
    _setup_logging(home)
    runtime = home / RUNTIME_FILE
    if wake_existing(runtime):
        log.info("програма вже працює — відкрив вкладку в ній")
        return
    settings = Settings(
        reports_dir=home / "reports",
        permits_dir=home / "permits",
        data_dir=home / "data",
        key_dir=home,
    )
    sys.exit(DesktopApp(settings, runtime).run())


if __name__ == "__main__":
    main()
